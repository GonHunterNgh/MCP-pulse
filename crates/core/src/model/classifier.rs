use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::ClientId;
use crate::macos::bundle::{extract_outermost_app_root, identify_bundled_ai_host};
use crate::macos::fd_probe::{FdProbeCapabilities, FdSummary};
use crate::macos::proc_collect::RawProcess;
use crate::model::catalog_vi::describe_server;
use crate::model::fingerprint::{
    compute_fingerprint_precanonical, compute_logical_fingerprint_precanonical, is_generic_stem,
    normalize_server_stem, CwdState,
};
use crate::model::orphan::{LineageTracker, OrphanVerdict, PathResolutionCache};
pub use crate::model::ClassifyOptions;
use crate::model::{
    AiHostGroup, ClassifiedProcess, ClassifiedSnapshot, ConfiguredServer, McpGroup, McpStatus,
    McpTransport, UserAppGroup,
};
use crate::policy::denylist::is_protected_ai_host_fields;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationStatus {
    Exact,
    Strong,
    Ambiguous,
    Unmatched,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationConfigCandidate {
    pub client: ClientId,
    pub server_name: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub url: Option<String>,
    pub cwd_state: CwdState,
    pub env_pairs: Vec<(String, String)>,
    pub has_non_tier1_env: bool,
    pub expected_fingerprint: Option<String>,
}

impl From<&ConfiguredServer> for CorrelationConfigCandidate {
    fn from(cfg: &ConfiguredServer) -> Self {
        let cwd_state = extract_cwd_flag_from_args(&cfg.args)
            .map(|p| CwdState::Known(canonicalize_path_or_keep(&p)))
            .unwrap_or_else(|| {
                if cfg.project_level {
                    CwdState::Unknown
                } else {
                    CwdState::Global
                }
            });
        Self {
            client: cfg.client,
            server_name: cfg.server_name.clone(),
            command: cfg.command.clone(),
            args: cfg.args.clone(),
            url: cfg.url.clone(),
            cwd_state,
            env_pairs: Vec::new(),
            has_non_tier1_env: false,
            expected_fingerprint: cfg.expected_fingerprint.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProcessCorrelationInput<'a> {
    pub proc: &'a RawProcess,
    pub real_host: &'a str,
    pub resolved_exe_path: Option<&'a str>,
    pub resolved_interpreter_path: Option<&'a str>,
    pub path_entries: &'a [String],
    pub env_readable: bool,
    pub process_fingerprint: Option<&'a str>,
}

impl<'a> ProcessCorrelationInput<'a> {
    pub fn from_raw(proc: &'a RawProcess, real_host: &'a str) -> Self {
        Self {
            proc,
            real_host,
            resolved_exe_path: None,
            resolved_interpreter_path: None,
            path_entries: &[],
            env_readable: !proc.env_pairs_redacted_handle.is_empty(),
            process_fingerprint: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateCorrelationScore {
    pub client: ClientId,
    pub server_name: String,
    pub score: i32,
    pub clamped_score: u8,
    pub exe_args_matched: bool,
    pub cwd_matched: bool,
    pub host_matched: bool,
    pub name_matched: bool,
    pub capped_by_unreadable_env: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationDecision {
    pub status: CorrelationStatus,
    pub winner: Option<CandidateCorrelationScore>,
    pub runner_up: Option<CandidateCorrelationScore>,
    pub scores: Vec<CandidateCorrelationScore>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyClass {
    Browser,
    Stateful,
    Stateless,
}

impl SafetyClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            SafetyClass::Browser => "browser",
            SafetyClass::Stateful => "stateful",
            SafetyClass::Stateless => "stateless",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "browser" => SafetyClass::Browser,
            "stateful" => SafetyClass::Stateful,
            _ => SafetyClass::Stateless,
        }
    }

    pub fn requires_single_consumer_lock(self) -> bool {
        matches!(self, SafetyClass::Browser | SafetyClass::Stateful)
    }
}

pub fn classify_safety_class(
    server_name: &str,
    command: Option<&str>,
    args: &[String],
    env_keys: &[String],
) -> SafetyClass {
    const BROWSER_KEYWORDS: &[&str] = &[
        "playwright",
        "puppeteer",
        "chrome-devtools",
        "browser-use",
        "selenium",
        "chromium",
        "msedge",
        "webkit",
    ];
    const BROWSER_ENV_PATTERNS: &[&str] = &["PROFILE_DIR", "USER_DATA_DIR", "CHROME_", "BROWSER_"];
    const STATEFUL_KEYWORDS: &[&str] = &[
        "sqlite", "postgres", "mysql", "redis", "mongo", "memory", "session", "terminal", "shell",
        "tmux", "ssh", "docker",
    ];
    const STATEFUL_ENV_PATTERNS: &[&str] = &["SESSION", "COOKIE", "STORAGE_DIR"];

    let name_lower = server_name.to_ascii_lowercase();
    let cmd_lower = command.map(|c| c.to_ascii_lowercase());
    let args_lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    let env_upper: Vec<String> = env_keys.iter().map(|k| k.to_ascii_uppercase()).collect();

    let matches_any = |keywords: &[&str], env_pats: &[&str]| -> bool {
        keywords.iter().any(|kw| {
            name_lower.contains(kw)
                || cmd_lower.as_deref().is_some_and(|c| c.contains(kw))
                || args_lower.iter().any(|a| a.contains(kw))
        }) || env_pats
            .iter()
            .any(|pat| env_upper.iter().any(|k| k.contains(pat)))
    };

    if matches_any(BROWSER_KEYWORDS, BROWSER_ENV_PATTERNS) {
        SafetyClass::Browser
    } else if matches_any(STATEFUL_KEYWORDS, STATEFUL_ENV_PATTERNS) {
        SafetyClass::Stateful
    } else {
        SafetyClass::Stateless
    }
}

pub fn classify_snapshot(
    procs: &[RawProcess],
    configured: &[ConfiguredServer],
    lineage: &mut LineageTracker,
    caps: FdProbeCapabilities,
) -> ClassifiedSnapshot {
    classify_snapshot_with_options(procs, configured, lineage, caps, ClassifyOptions::default())
}

pub fn classify_snapshot_with_options(
    procs: &[RawProcess],
    configured: &[ConfiguredServer],
    lineage: &mut LineageTracker,
    _caps: FdProbeCapabilities,
    options: ClassifyOptions,
) -> ClassifiedSnapshot {
    lineage.observe(procs);

    let by_pid: HashMap<u32, &RawProcess> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut children_map: HashMap<u32, Vec<u32>> = HashMap::new();
    for p in procs {
        if p.pid != p.ppid && p.ppid > 0 {
            children_map.entry(p.ppid).or_default().push(p.pid);
        }
    }

    // -----------------------------------------------------------------------
    // Layer 1: Identify MCP Server roots FIRST (match config -> heuristics).
    // -----------------------------------------------------------------------
    struct McpRootCandidate<'a> {
        proc: &'a RawProcess,
        server_name: String,
        client: Option<ClientId>,
        real_host: String,
        fingerprint: String,
        logical_fingerprint: String,
        transport: McpTransport,
        is_shared_daemon: bool,
    }

    // Precompute resolved executable/interpreter paths, canonical CWDs, stems, and semantic args
    // ONCE per snapshot (backed by `lineage.path_cache`), eliminating the O(procs × configs)
    // `realpath` / `open` syscall storm on 2-second daemon ticks.
    let prepared_configs: Vec<PreparedConfigCandidate<'_>> = configured
        .iter()
        .enumerate()
        .map(|(idx, cfg)| {
            PreparedConfigCandidate::from_configured(idx, cfg, &mut lineage.path_cache)
        })
        .collect();

    let any_expected_fp = configured.iter().any(|c| c.expected_fingerprint.is_some());
    let mut raw_candidates: Vec<McpRootCandidate<'_>> = Vec::new();
    for proc in procs {
        if is_mcp_pulse_self(proc) || is_ai_host_or_wrapper(proc) || is_chromium_family(proc) {
            continue;
        }
        let proc_canon_exe = lineage.path_cache.canonicalize_or_keep(&proc.exe_path);
        let fp_precomputed = any_expected_fp.then(|| {
            compute_fingerprint_precanonical(
                &proc_canon_exe,
                &proc.args,
                proc.cwd.as_deref(),
                &proc.env_pairs_redacted_handle,
                &options.salt,
            )
        });
        let real_host = resolve_real_host(proc, &by_pid, lineage);

        if let Some(cfg) = match_configured_server_prepared(
            proc,
            &proc_canon_exe,
            fp_precomputed.as_deref(),
            &real_host,
            &by_pid,
            configured,
            &prepared_configs,
            &mut lineage.path_cache,
        ) {
            let fp = fp_precomputed.unwrap_or_else(|| {
                compute_fingerprint_precanonical(
                    &proc_canon_exe,
                    &proc.args,
                    proc.cwd.as_deref(),
                    &proc.env_pairs_redacted_handle,
                    &options.salt,
                )
            });
            let logical_fp = compute_logical_fingerprint_precanonical(
                &proc_canon_exe,
                &proc.args,
                &proc.env_pairs_redacted_handle,
                &options.salt,
            );
            let transport = infer_transport(proc, Some(cfg));
            let shared = is_shared_daemon_name(&cfg.server_name, proc);
            raw_candidates.push(McpRootCandidate {
                proc,
                server_name: cfg.server_name.clone(),
                client: Some(cfg.client),
                real_host,
                fingerprint: fp,
                logical_fingerprint: logical_fp,
                transport,
                is_shared_daemon: shared,
            });
        } else if let Some(heuristic_name) = detect_heuristic_mcp_name(proc) {
            let fp = fp_precomputed.unwrap_or_else(|| {
                compute_fingerprint_precanonical(
                    &proc_canon_exe,
                    &proc.args,
                    proc.cwd.as_deref(),
                    &proc.env_pairs_redacted_handle,
                    &options.salt,
                )
            });
            let logical_fp = compute_logical_fingerprint_precanonical(
                &proc_canon_exe,
                &proc.args,
                &proc.env_pairs_redacted_handle,
                &options.salt,
            );
            let transport = infer_transport(proc, None);
            let shared = is_shared_daemon_name(&heuristic_name, proc);
            raw_candidates.push(McpRootCandidate {
                proc,
                server_name: heuristic_name,
                client: None,
                real_host,
                fingerprint: fp,
                logical_fingerprint: logical_fp,
                transport,
                is_shared_daemon: shared,
            });
        }
    }

    // Deduplicate nested MCP candidates: keep the topmost MCP root in a chain.
    let candidate_pids: HashSet<u32> = raw_candidates.iter().map(|c| c.proc.pid).collect();
    let mcp_roots: Vec<McpRootCandidate<'_>> = raw_candidates
        .into_iter()
        .filter(|c| {
            let ancestors = collect_all_ancestors(c.proc, &by_pid, lineage);
            !ancestors.iter().any(|apid| candidate_pids.contains(apid))
        })
        .collect();
    let mcp_root_set: HashSet<u32> = mcp_roots.iter().map(|r| r.proc.pid).collect();

    // Evaluate Chromium processes ONCE against the full ancestor chain + headless + ephemeral rule.
    let chromium_owner_by_pid =
        evaluate_chromium_attribution(procs, &by_pid, lineage, &mcp_root_set);

    let mut claimed_pids: HashSet<u32> = HashSet::new();
    let mut mcps: Vec<McpGroup> = Vec::with_capacity(mcp_roots.len());

    for root in &mcp_roots {
        let mut subtree_pids = Vec::new();
        let mut queue = std::collections::VecDeque::new();
        claimed_pids.insert(root.proc.pid);

        if let Some(direct_children) = children_map.get(&root.proc.pid) {
            for &cpid in direct_children {
                queue.push_back(cpid);
            }
        }

        while let Some(cur_pid) = queue.pop_front() {
            if claimed_pids.contains(&cur_pid) || mcp_root_set.contains(&cur_pid) {
                continue;
            }
            let Some(&cur_proc) = by_pid.get(&cur_pid) else {
                continue;
            };
            if is_mcp_pulse_self(cur_proc)
                || is_system_process(cur_proc)
                || is_protected_ai_host_fields(&cur_proc.exe_path, &cur_proc.comm, &cur_proc.args)
            {
                continue;
            }
            if is_chromium_family(cur_proc) {
                // Strictly only admit Chromium if attributed to this MCP root.
                if chromium_owner_by_pid.get(&cur_pid) != Some(&root.proc.pid) {
                    continue;
                }
            }
            claimed_pids.insert(cur_pid);
            subtree_pids.push(cur_pid);
            if let Some(next_children) = children_map.get(&cur_pid) {
                for &npid in next_children {
                    queue.push_back(npid);
                }
            }
        }

        // Also catch any Chromium process whose ancestor chain contains this MCP root even if
        // an intermediate wrapper exited and caused reparenting to PID 1.
        for (&ch_pid, &owner_mcp) in &chromium_owner_by_pid {
            if owner_mcp == root.proc.pid && !claimed_pids.contains(&ch_pid) {
                claimed_pids.insert(ch_pid);
                subtree_pids.push(ch_pid);
            }
        }

        let children: Vec<ClassifiedProcess> = subtree_pids
            .iter()
            .filter_map(|pid| by_pid.get(pid).map(|p| to_classified_process(p)))
            .collect();

        let self_bytes = root.proc.phys_footprint_bytes;
        let tree_bytes = children.iter().fold(self_bytes, |acc, c| {
            acc.saturating_add(c.self_phys_footprint_bytes)
        });

        let description_vi =
            describe_server(&root.server_name, &root.proc.exe_path, &root.proc.args);
        let stale_cwd = root
            .proc
            .cwd
            .as_deref()
            .is_some_and(|p| !Path::new(p).is_dir());

        mcps.push(McpGroup {
            server_name: root.server_name.clone(),
            client: root.client,
            real_host: root.real_host.clone(),
            description_vi,
            fingerprint: root.fingerprint.clone(),
            logical_fingerprint: root.logical_fingerprint.clone(),
            logical_duplicate_count: 1,
            stale_cwd,
            status: McpStatus::Active,
            is_shared_daemon: root.is_shared_daemon,
            root_pid: root.proc.pid,
            start_abstime: root.proc.start_abstime,
            self_phys_footprint_bytes: self_bytes,
            tree_upper_bound_bytes: tree_bytes,
            children,
            cwd: root.proc.cwd.clone(),
            transport: root.transport,
            orphan_verdict: OrphanVerdict::NotOrphan,
        });
    }

    // 2-tier duplicate counting: exact instance fingerprint OR cross-workspace logical fingerprint.
    let mut fp_counts: HashMap<String, usize> = HashMap::new();
    let mut logical_fp_counts: HashMap<String, usize> = HashMap::new();
    for mcp in &mcps {
        *fp_counts.entry(mcp.fingerprint.clone()).or_insert(0) += 1;
        *logical_fp_counts
            .entry(mcp.logical_fingerprint.clone())
            .or_insert(0) += 1;
    }
    for mcp in &mut mcps {
        let lcount = logical_fp_counts
            .get(&mcp.logical_fingerprint)
            .copied()
            .unwrap_or(1);
        mcp.logical_duplicate_count = lcount;
        if fp_counts.get(&mcp.fingerprint).copied().unwrap_or(0) > 1 || lcount > 1 {
            mcp.status = McpStatus::Duplicate;
        }
    }

    // -----------------------------------------------------------------------
    // Layer 2: AI Hosts & Dev Runtimes (excluding MCP-claimed PIDs).
    // -----------------------------------------------------------------------
    let mut ai_groups_map: HashMap<(String, bool), Vec<&RawProcess>> = HashMap::new();
    for proc in procs {
        if claimed_pids.contains(&proc.pid) {
            continue;
        }
        if let Some((host_name, protected)) = classify_ai_host_or_runtime(proc) {
            claimed_pids.insert(proc.pid);
            ai_groups_map
                .entry((host_name, protected))
                .or_default()
                .push(proc);
        }
    }

    let mut ai_hosts: Vec<AiHostGroup> = ai_groups_map
        .into_iter()
        .map(|((name, protected), mut group_procs)| {
            group_procs.sort_by_key(|p| p.pid);
            let root = group_procs[0];
            let processes: Vec<ClassifiedProcess> = group_procs
                .iter()
                .map(|p| to_classified_process(p))
                .collect();
            let tree_upper_bound_bytes = processes.iter().fold(0u64, |acc, p| {
                acc.saturating_add(p.self_phys_footprint_bytes)
            });
            AiHostGroup {
                name,
                protected,
                root_pid: root.pid,
                start_abstime: root.start_abstime,
                self_phys_footprint_bytes: root.phys_footprint_bytes,
                tree_upper_bound_bytes,
                processes,
            }
        })
        .collect();
    ai_hosts.sort_by_key(|a| std::cmp::Reverse(a.tree_upper_bound_bytes));

    // -----------------------------------------------------------------------
    // Layer 3: User Apps grouped by outermost .app bundle + System filtering.
    // -----------------------------------------------------------------------
    let mut hidden_system_count = 0usize;
    let mut system_processes = Vec::new();
    let mut user_app_map: HashMap<(String, Option<String>), Vec<&RawProcess>> = HashMap::new();

    for proc in procs {
        if claimed_pids.contains(&proc.pid) {
            continue;
        }
        if is_system_process(proc) {
            if options.include_system {
                system_processes.push(to_classified_process(proc));
            } else {
                hidden_system_count += 1;
            }
            continue;
        }

        let bundle = extract_outermost_app_bundle(&proc.exe_path);
        let key = if let Some((app_name, bundle_path)) = bundle {
            (app_name, Some(bundle_path))
        } else {
            let name = basename_or_comm(&proc.exe_path, &proc.comm);
            (name, None)
        };
        user_app_map.entry(key).or_default().push(proc);
    }

    let mut user_apps: Vec<UserAppGroup> = user_app_map
        .into_iter()
        .map(|((app_name, bundle_path), mut group_procs)| {
            // Prefer the process whose parent isn't in the same group (or lowest PID) as primary.
            let group_pids: HashSet<u32> = group_procs.iter().map(|p| p.pid).collect();
            group_procs.sort_by_key(|p| {
                let is_root = !group_pids.contains(&p.ppid);
                (!is_root, p.pid)
            });
            let primary = group_procs[0];
            let processes: Vec<ClassifiedProcess> = group_procs
                .iter()
                .map(|p| to_classified_process(p))
                .collect();
            let tree_upper_bound_bytes = processes.iter().fold(0u64, |acc, p| {
                acc.saturating_add(p.self_phys_footprint_bytes)
            });
            UserAppGroup {
                app_name,
                bundle_path,
                self_phys_footprint_bytes: primary.phys_footprint_bytes,
                tree_upper_bound_bytes,
                processes,
            }
        })
        .collect();
    user_apps.sort_by_key(|a| std::cmp::Reverse(a.tree_upper_bound_bytes));

    ClassifiedSnapshot {
        mcps,
        ai_hosts,
        user_apps,
        hidden_system_count,
        system_processes,
    }
}

pub fn attach_orphan_verdict(
    mcp: &mut McpGroup,
    proc: &RawProcess,
    lineage: &LineageTracker,
    parent_alive: bool,
    fds: &FdSummary,
    samples: &[crate::model::orphan::ActivitySample],
    caps: FdProbeCapabilities,
) {
    let verdict = crate::model::orphan::evaluate_orphan(
        proc,
        mcp.transport,
        lineage,
        parent_alive,
        fds,
        samples,
        mcp.is_shared_daemon,
        caps,
    );
    mcp.orphan_verdict = verdict;
    match verdict {
        OrphanVerdict::VerifiedOrphan => mcp.status = McpStatus::Orphan,
        OrphanVerdict::SuspectedOrphan => mcp.status = McpStatus::SuspectedOrphan,
        OrphanVerdict::NotOrphan => {}
    }
}

fn to_classified_process(proc: &RawProcess) -> ClassifiedProcess {
    ClassifiedProcess {
        pid: proc.pid,
        ppid: proc.ppid,
        pgid: proc.pgid,
        uid: proc.uid,
        start_abstime: proc.start_abstime,
        comm: proc.comm.clone(),
        exe_path: proc.exe_path.clone(),
        args: proc.args.clone(),
        self_phys_footprint_bytes: proc.phys_footprint_bytes,
        resident_bytes: proc.resident_bytes,
    }
}

fn resolve_real_host(
    proc: &RawProcess,
    by_pid: &HashMap<u32, &RawProcess>,
    lineage: &LineageTracker,
) -> String {
    let ancestors = collect_all_ancestors(proc, by_pid, lineage);
    for apid in ancestors {
        if let Some(&aproc) = by_pid.get(&apid) {
            if let Some(host) = match_host_signature(aproc) {
                return host.to_string();
            }
        } else if let Some(host) = lineage.host_hint_for_pid(apid) {
            return host.to_string();
        }
    }
    "Unknown".to_string()
}

pub fn match_host_signature(proc: &RawProcess) -> Option<&'static str> {
    if let Some(bundled_host) = identify_bundled_ai_host(&proc.exe_path) {
        return Some(bundled_host);
    }

    let exe_lower = proc.exe_path.to_ascii_lowercase();
    let comm_lower = proc.comm.to_ascii_lowercase();
    let base = file_name_lower(&proc.exe_path);
    let args_lower = proc.args.join(" ").to_ascii_lowercase();

    if exe_lower.contains("/opencode.app/")
        || base == "opencode"
        || base == "opencode-cli"
        || comm_lower == "opencode"
        || comm_lower == "opencode-cli"
    {
        return Some("OpenCode");
    }

    if exe_lower.contains("/antigravity.app/")
        || exe_lower.contains("/antigravity ide.app/")
        || exe_lower.contains("/.gemini/bin/agy")
        || base == "antigravity"
        || (base == "agy" && exe_lower.contains("/.gemini/"))
        || comm_lower == "antigravity"
        || comm_lower.starts_with("antigravity helper")
        || comm_lower.starts_with("antigravity ide")
        || ((base.contains("language_server") || comm_lower.contains("language_server"))
            && (exe_lower.contains("antigravity") || args_lower.contains("antigravity")))
    {
        return Some("Antigravity");
    }

    if exe_lower.contains("/.hermes/")
        || base == "hermes"
        || comm_lower == "hermes"
        || ((base == "python" || base.starts_with("python3"))
            && proc.args.iter().any(|a| {
                let al = a.to_ascii_lowercase();
                al.contains("/.hermes/")
                    || al.ends_with("/hermes")
                    || al == "hermes"
                    || al.contains("hermes_cli")
                    || al.contains("hermes-agent")
            }))
    {
        return Some("Hermes");
    }

    if exe_lower.contains("/claude.app/")
        || base == "claude"
        || comm_lower == "claude"
        || comm_lower.starts_with("claude helper")
    {
        return Some("Claude");
    }

    if exe_lower.contains("/codex.app/")
        || base == "codex"
        || comm_lower == "codex"
        || comm_lower.starts_with("codex helper")
    {
        return Some("Codex");
    }

    if exe_lower.contains("/visual studio code - insiders.app/")
        || exe_lower.contains("/code - insiders helper")
        || comm_lower.starts_with("code - insiders helper")
        || ((base == "code-insiders" || comm_lower == "code-insiders")
            && (exe_lower.contains("visual studio code - insiders")
                || exe_lower.contains("/code - insiders.app/")))
    {
        return Some("VS Code Insiders");
    }

    if exe_lower.contains("/visual studio code.app/")
        || exe_lower.contains("/code helper")
        || comm_lower.starts_with("code helper")
        || ((base == "code" || comm_lower == "code")
            && (exe_lower.contains("visual studio code") || exe_lower.contains("/code.app/")))
    {
        return Some("VS Code");
    }

    if base == "gemini"
        || comm_lower == "gemini"
        || is_gemini_cli_runner_invocation(&base, &proc.args)
    {
        return Some("Gemini CLI");
    }

    None
}

fn is_gemini_cli_script_entrypoint(arg: &str) -> bool {
    let al = arg.to_ascii_lowercase();
    al.contains("/@google/gemini-cli/")
        || al.ends_with("/@google/gemini-cli")
        || al.ends_with("/gemini-cli")
        || al.contains("/gemini-cli/")
        || al.ends_with("/bin/gemini")
        || al.ends_with("/.bin/gemini")
}

fn is_gemini_cli_package_spec(arg: &str) -> bool {
    let al = arg.to_ascii_lowercase();
    al == "@google/gemini-cli"
        || al.starts_with("@google/gemini-cli@")
        || al == "gemini-cli"
        || al.starts_with("gemini-cli@")
}

fn is_gemini_cli_pkg_runner_invocation(args: &[String]) -> bool {
    let mut saw_gemini_pkg_flag = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            let Some(cmd) = args.get(i + 1) else {
                return false;
            };
            let cmd_lower = cmd.to_ascii_lowercase();
            return is_gemini_cli_package_spec(cmd)
                || is_gemini_cli_script_entrypoint(cmd)
                || (saw_gemini_pkg_flag && matches!(cmd_lower.as_str(), "gemini" | "gemini-cli"));
        }
        if arg == "-p" || arg == "--package" {
            if let Some(pkg) = args.get(i + 1) {
                if is_gemini_cli_package_spec(pkg) {
                    saw_gemini_pkg_flag = true;
                }
            }
            i += 2;
            continue;
        }
        if let Some(pkg) = arg
            .strip_prefix("--package=")
            .or_else(|| arg.strip_prefix("-p="))
        {
            if is_gemini_cli_package_spec(pkg) {
                saw_gemini_pkg_flag = true;
            }
            i += 1;
            continue;
        }
        if matches!(
            arg,
            "--cache" | "--userconfig" | "--node-arg" | "-n" | "--workspace" | "-w"
        ) {
            i += 2;
            continue;
        }
        if arg == "-c" || arg == "--call" {
            if saw_gemini_pkg_flag {
                if let Some(cmd_str) = args.get(i + 1) {
                    if let Some(first_tok) = cmd_str.split_whitespace().next() {
                        let first_lower = first_tok.to_ascii_lowercase();
                        return matches!(first_lower.as_str(), "gemini" | "gemini-cli")
                            || is_gemini_cli_script_entrypoint(first_tok);
                    }
                }
            }
            return false;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        let cmd_lower = arg.to_ascii_lowercase();
        return is_gemini_cli_package_spec(arg)
            || is_gemini_cli_script_entrypoint(arg)
            || (saw_gemini_pkg_flag && matches!(cmd_lower.as_str(), "gemini" | "gemini-cli"));
    }
    false
}

fn is_gemini_cli_runner_invocation(base: &str, args: &[String]) -> bool {
    if !matches!(base, "node" | "bun" | "npx" | "bunx") {
        return false;
    }
    let rest = if let Some(first) = args.first() {
        let first_base = file_name_lower(first);
        if first_base == base || (base == "node" && first_base.starts_with("node")) {
            &args[1..]
        } else {
            args
        }
    } else {
        return false;
    };

    match base {
        "npx" | "bunx" => is_gemini_cli_pkg_runner_invocation(rest),
        "node" => {
            let mut i = 0usize;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--" {
                    return rest
                        .get(i + 1)
                        .is_some_and(|s| is_gemini_cli_script_entrypoint(s));
                }
                if matches!(arg, "-e" | "--eval" | "-p" | "--print")
                    || arg.starts_with("--eval=")
                    || arg.starts_with("--print=")
                {
                    return false;
                }
                if matches!(
                    arg,
                    "-r" | "--require"
                        | "--import"
                        | "--loader"
                        | "--experimental-loader"
                        | "-C"
                        | "--conditions"
                        | "--env-file"
                        | "--env-file-if-exists"
                        | "--max-old-space-size"
                        | "--redirect-warnings"
                        | "--title"
                        | "--input-type"
                        | "--dns-result-order"
                        | "--diagnostic-dir"
                        | "--cpu-prof-dir"
                        | "--heap-prof-dir"
                        | "--heapsnapshot-signal"
                ) {
                    i += 2;
                    continue;
                }
                if arg.starts_with('-') {
                    i += 1;
                    continue;
                }
                return is_gemini_cli_script_entrypoint(arg);
            }
            false
        }
        "bun" => {
            let mut i = 0usize;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--" {
                    return rest
                        .get(i + 1)
                        .is_some_and(|s| is_gemini_cli_script_entrypoint(s));
                }
                if matches!(arg, "-e" | "--eval" | "-p" | "--print") {
                    return false;
                }
                if matches!(
                    arg,
                    "--cwd" | "--env-file" | "--preload" | "-r" | "--config" | "-c"
                ) {
                    i += 2;
                    continue;
                }
                if arg.starts_with('-') {
                    i += 1;
                    continue;
                }
                if arg == "x" {
                    return is_gemini_cli_pkg_runner_invocation(&rest[i + 1..]);
                }
                if arg == "run" {
                    let mut j = i + 1;
                    while j < rest.len() && rest[j].starts_with('-') {
                        j += 1;
                    }
                    return rest.get(j).is_some_and(|target| {
                        is_gemini_cli_script_entrypoint(target)
                            || is_gemini_cli_package_spec(target)
                    });
                }
                return is_gemini_cli_script_entrypoint(arg);
            }
            false
        }
        _ => false,
    }
}

fn is_vscode_extension_client(client: ClientId) -> bool {
    matches!(client, ClientId::Cline | ClientId::RooCode)
}

fn is_vscode_root_dir(seg: &str) -> bool {
    matches!(
        seg,
        ".vscode"
            | ".vscode-insiders"
            | ".vscode-oss"
            | ".vscode-server"
            | ".vscode-server-insiders"
    )
}

fn is_vscode_app_support_dir(seg: &str) -> bool {
    matches!(seg, "code" | "code - insiders" | "code - oss" | "vscodium")
}

#[derive(Debug, Default)]
struct ConfiguredVsCodeRoots {
    ext_roots: Vec<Vec<String>>,
    user_data_roots: Vec<Vec<String>>,
}

fn is_vscode_ext_dir_name(child: &str, ext_id: &str) -> bool {
    child == ext_id
        || child
            .strip_prefix(ext_id)
            .is_some_and(|rest| rest.starts_with('-'))
}

fn normalize_path_segments(raw: &str) -> (bool, Vec<String>) {
    let trimmed = raw.trim().trim_matches(|c| matches!(c, '"' | '\''));
    let normalized = trimmed.replace('\\', "/");
    let is_abs = normalized.starts_with('/');
    let mut out: Vec<String> = Vec::new();
    for seg in normalized.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                if is_abs || out.last().is_some_and(|last| last != "..") {
                    out.pop();
                } else {
                    out.push("..".to_string());
                }
            }
            other => out.push(other.to_ascii_lowercase()),
        }
    }
    (is_abs, out)
}

fn push_configured_root(dst: &mut Vec<Vec<String>>, raw: &str, cwd: Option<&str>) {
    let trimmed = raw.trim().trim_matches(|c| matches!(c, '"' | '\''));
    if trimmed.is_empty() {
        return;
    }
    let resolved = if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        trimmed.to_string()
    } else if let Some(base) = cwd.map(str::trim).filter(|s| !s.is_empty()) {
        Path::new(base).join(trimmed).to_string_lossy().into_owned()
    } else {
        return;
    };

    let (is_abs, segs) = normalize_path_segments(&resolved);
    if is_abs && !segs.is_empty() && !dst.contains(&segs) {
        dst.push(segs);
    }
    if let Ok(canon) = std::fs::canonicalize(&resolved) {
        let (c_abs, c_segs) = normalize_path_segments(&canon.to_string_lossy());
        if c_abs && !c_segs.is_empty() && !dst.contains(&c_segs) {
            dst.push(c_segs);
        }
    }
}

fn extract_vscode_flag_values(args: &[String], flag: &str) -> Vec<String> {
    let mut out = Vec::new();
    let eq_prefix = format!("{flag}=");
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if let Some(val) = arg.strip_prefix(&eq_prefix) {
            if !val.trim().is_empty() {
                out.push(val.to_string());
            }
            i += 1;
        } else if arg == flag {
            if let Some(next) = args.get(i + 1) {
                if !next.trim().is_empty() && !next.starts_with('-') {
                    out.push(next.clone());
                }
                i += 2;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn collect_configured_vscode_roots(
    proc: &RawProcess,
    by_pid: Option<&HashMap<u32, &RawProcess>>,
) -> ConfiguredVsCodeRoots {
    use secrecy::ExposeSecret;

    let mut roots = ConfiguredVsCodeRoots::default();
    let mut visited = HashSet::new();
    let mut current: Option<&RawProcess> = Some(proc);
    let mut hops = 0usize;
    let mut saw_vscode_host = false;

    while let Some(cur) = current {
        if hops >= 16 || !visited.insert(cur.pid) {
            break;
        }
        let is_vscode_host = cur.pid != proc.pid && match_host_signature(cur) == Some("VS Code");
        if saw_vscode_host && !is_vscode_host {
            // Left the contiguous VS Code host process tree that established attribution.
            break;
        }
        if is_vscode_host {
            saw_vscode_host = true;
        }
        let cwd = cur.cwd.as_deref();
        if cur.pid == proc.pid || is_vscode_host {
            for (k, v) in &cur.env_pairs_redacted_handle {
                if k.eq_ignore_ascii_case("VSCODE_EXTENSIONS") {
                    push_configured_root(&mut roots.ext_roots, v.expose_secret(), cwd);
                }
            }
        }
        if is_vscode_host {
            for val in extract_vscode_flag_values(&cur.args, "--extensions-dir") {
                push_configured_root(&mut roots.ext_roots, &val, cwd);
            }
            for val in extract_vscode_flag_values(&cur.args, "--user-data-dir") {
                push_configured_root(&mut roots.user_data_roots, &val, cwd);
            }
        }
        if cur.ppid <= 1 {
            break;
        }
        current = by_pid.and_then(|map| map.get(&cur.ppid).copied());
        hops += 1;
    }

    roots
}

fn path_has_vscode_extension_marker(
    raw: &str,
    ext_id: &str,
    configured_roots: &ConfiguredVsCodeRoots,
) -> bool {
    // Only recognize VS Code extension IDs under an actual VS Code installation/storage root
    // (e.g. `.vscode/extensions/<id>`, `.vscode/globalStorage/<id>`, `Code/User/globalStorage/<id>`)
    // OR under the actual host's configured `--extensions-dir` / `VSCODE_EXTENSIONS` /
    // `--user-data-dir` root. Arbitrary workspace paths (`/home/dev/project/extensions/<id>`) and
    // non-path arguments (`--package=<id>`) MUST NOT match.
    let candidate = if let Some(rest) = raw.strip_prefix('-') {
        match rest.split_once('=') {
            Some((_, val)) => val,
            None => return false,
        }
    } else {
        raw
    };
    if !candidate.contains('/') && !candidate.contains('\\') {
        return false;
    }
    let (is_abs, segments) = normalize_path_segments(candidate);
    if is_abs {
        for ext_root in &configured_roots.ext_roots {
            if segments.len() > ext_root.len()
                && segments[..ext_root.len()] == ext_root[..]
                && is_vscode_ext_dir_name(&segments[ext_root.len()], ext_id)
            {
                return true;
            }
        }
        for ud_root in &configured_roots.user_data_roots {
            if segments.len() >= ud_root.len() + 3
                && segments[..ud_root.len()] == ud_root[..]
                && segments[ud_root.len()] == "user"
                && matches!(
                    segments[ud_root.len() + 1].as_str(),
                    "globalstorage" | "workspacestorage"
                )
                && is_vscode_ext_dir_name(&segments[ud_root.len() + 2], ext_id)
            {
                return true;
            }
        }
    }
    for i in 2..segments.len() {
        let child = segments[i].as_str();
        let parent = segments[i - 1].as_str();
        let grand = segments[i - 2].as_str();
        if !is_vscode_ext_dir_name(child, ext_id) {
            continue;
        }
        if parent == "extensions" && is_vscode_root_dir(grand) {
            return true;
        }
        if matches!(parent, "globalstorage" | "workspacestorage") {
            if is_vscode_root_dir(grand) {
                return true;
            }
            if i >= 3 && grand == "user" && is_vscode_app_support_dir(segments[i - 3].as_str()) {
                return true;
            }
        }
    }
    false
}

fn detect_vscode_extension_hint(
    proc: &RawProcess,
    by_pid: Option<&HashMap<u32, &RawProcess>>,
) -> Option<ClientId> {
    let mut saw_cline = false;
    let mut saw_roo = false;
    let configured_roots = collect_configured_vscode_roots(proc, by_pid);

    // Only recognize explicit VS Code extension installation / storage path components
    // (default roots or the host's configured `--extensions-dir` / `VSCODE_EXTENSIONS` /
    // `--user-data-dir`) or extension-owned env vars — NEVER ordinary workspace paths or
    // package-name arguments!
    let mut check_extension_marker = |text: &str| {
        if path_has_vscode_extension_marker(text, "saoudrizwan.claude-dev", &configured_roots) {
            saw_cline = true;
        }
        if path_has_vscode_extension_marker(text, "rooveterinaryinc.roo-cline", &configured_roots) {
            saw_roo = true;
        }
    };

    check_extension_marker(&proc.exe_path);
    for arg in &proc.args {
        check_extension_marker(arg);
    }
    if let Some(ref cwd) = proc.cwd {
        check_extension_marker(cwd);
    }
    for (k, _) in &proc.env_pairs_redacted_handle {
        let kl = k.to_ascii_lowercase();
        if kl.starts_with("cline_") {
            saw_cline = true;
        }
        if kl.starts_with("roo_code_") || kl.starts_with("roo_cline_") {
            saw_roo = true;
        }
    }

    match (saw_cline, saw_roo) {
        (true, false) => Some(ClientId::Cline),
        (false, true) => Some(ClientId::RooCode),
        _ => None,
    }
}

fn host_matches_client_with_hint(
    real_host: &str,
    client: ClientId,
    vscode_ext_hint: Option<ClientId>,
) -> bool {
    if real_host == "VS Code" {
        return match vscode_ext_hint {
            Some(ext) => client == ext,
            None => matches!(
                client,
                ClientId::VsCode | ClientId::Cline | ClientId::RooCode
            ),
        };
    }
    real_host_matches_client(real_host, client)
}

fn real_host_matches_client(real_host: &str, client: ClientId) -> bool {
    match real_host {
        "OpenCode" => matches!(client, ClientId::OpenCodeJsonc | ClientId::OpenCodeJson),
        "Antigravity" => client == ClientId::Antigravity,
        "Hermes" => client == ClientId::Hermes,
        "Claude" => matches!(client, ClientId::ClaudeDesktop | ClientId::ClaudeCode),
        "Codex" => client == ClientId::Codex,
        "VS Code" => matches!(
            client,
            ClientId::VsCode | ClientId::Cline | ClientId::RooCode
        ),
        "VS Code Insiders" => client == ClientId::VsCodeInsiders,
        "Gemini CLI" => client == ClientId::GeminiCli,
        "Cursor" => client == ClientId::Cursor,
        "Windsurf" => client == ClientId::Windsurf,
        "Orca" => false,
        _ => true,
    }
}

/// Deterministic 0..100 correlation scorer (`SPEC_V2_3.md §4.2`):
/// - Canonical resolved exe + semantic args (+ HMAC/env check when readable): `+45`
/// - `cwd` exact match (or both explicitly `Global`): `+25` (`Unknown`: `-15`; mismatch: `-40`)
/// - Nearest-host ancestry matches client family: `+20`
/// - Unambiguous normalized server/package name match (`_` == `-`, lowercase; never generic): `+10`
/// - Top-2 within `10` pts -> `Ambiguous`; unreadable process env + non-Tier-1 config env -> capped at `89` (`Strong`).
pub fn score_process_to_config(
    input: &ProcessCorrelationInput<'_>,
    candidates: &[CorrelationConfigCandidate],
) -> CorrelationDecision {
    let mut local_cache = PathResolutionCache::default();
    score_process_to_config_with_cache(input, candidates, &mut local_cache)
}

/// Same deterministic scorer as `score_process_to_config`, reusing `lineage`'s bounded TTL path cache.
pub fn score_process_to_config_with_lineage(
    input: &ProcessCorrelationInput<'_>,
    candidates: &[CorrelationConfigCandidate],
    lineage: &mut LineageTracker,
) -> CorrelationDecision {
    score_process_to_config_with_cache(input, candidates, &mut lineage.path_cache)
}

struct PreparedProcessIdentity {
    canon_exe: String,
    exe_base: String,
    interp_canon: Option<String>,
}

impl PreparedProcessIdentity {
    fn from_input(input: &ProcessCorrelationInput<'_>, cache: &mut PathResolutionCache) -> Self {
        let canon_exe = input
            .resolved_exe_path
            .map(|p| cache.canonicalize_or_keep(p))
            .unwrap_or_else(|| cache.canonicalize_or_keep(&input.proc.exe_path));
        let exe_base = file_name_lower(&canon_exe);
        let interp_canon = input
            .resolved_interpreter_path
            .map(|p| cache.canonicalize_or_keep(p));
        Self {
            canon_exe,
            exe_base,
            interp_canon,
        }
    }
}

struct PreparedConfigCandidate<'a> {
    idx: usize,
    client: ClientId,
    server_name: &'a str,
    expected_fingerprint: Option<&'a str>,
    has_non_tier1_env: bool,
    cfg_cmd: Option<&'a str>,
    cfg_cmd_base: String,
    cfg_canon_exe: String,
    cfg_interp_canon: Option<String>,
    cfg_resolved_on_disk: bool,
    cfg_cwd_canon: CwdState,
    cfg_stems: HashSet<String>,
    args_empty: bool,
    semantic_cfg_args: Vec<(&'a str, Option<String>)>,
}

impl<'a> PreparedConfigCandidate<'a> {
    fn from_configured(
        idx: usize,
        cfg: &'a ConfiguredServer,
        cache: &mut PathResolutionCache,
    ) -> Self {
        let cfg_cwd_canon = extract_cwd_flag_from_args(&cfg.args)
            .map(|p| CwdState::Known(cache.canonicalize_or_keep(&p)))
            .unwrap_or_else(|| {
                if cfg.project_level {
                    CwdState::Unknown
                } else {
                    CwdState::Global
                }
            });
        let cfg_cmd = cfg
            .command
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (cfg_cmd_base, cfg_canon_exe, cfg_interp_canon, cfg_resolved_on_disk) =
            if let Some(cmd) = cfg_cmd {
                let base = file_name_lower(cmd);
                let mut canon = if cmd.contains('/') {
                    cache.canonicalize_or_keep(cmd)
                } else {
                    cmd.to_string()
                };
                let mut interp = None;
                let mut resolved_on_disk = false;
                if cmd.contains('/') {
                    if let Ok((rc, ri)) = cache.resolve_exec_paths_only(cmd, &[]) {
                        canon = rc;
                        interp = ri;
                        resolved_on_disk = true;
                    }
                }
                (base, canon, interp, resolved_on_disk)
            } else {
                (String::new(), String::new(), None, false)
            };

        let cfg_stems = build_cfg_stems(&cfg.server_name);
        let semantic_cfg_args = cfg
            .args
            .iter()
            .filter(|a| !matches!(a.as_str(), "-y" | "--yes" | "dlx" | "--from"))
            .map(|a| {
                let canon = if a.contains('/') {
                    Some(cache.canonicalize_or_keep(a))
                } else {
                    None
                };
                (a.as_str(), canon)
            })
            .collect();

        Self {
            idx,
            client: cfg.client,
            server_name: cfg.server_name.as_str(),
            expected_fingerprint: cfg.expected_fingerprint.as_deref(),
            has_non_tier1_env: false,
            cfg_cmd,
            cfg_cmd_base,
            cfg_canon_exe,
            cfg_interp_canon,
            cfg_resolved_on_disk,
            cfg_cwd_canon,
            cfg_stems,
            args_empty: cfg.args.is_empty(),
            semantic_cfg_args,
        }
    }
}

fn score_process_to_config_with_cache(
    input: &ProcessCorrelationInput<'_>,
    candidates: &[CorrelationConfigCandidate],
    cache: &mut PathResolutionCache,
) -> CorrelationDecision {
    let proc_id = PreparedProcessIdentity::from_input(input, cache);
    let proc_stems = extract_process_stems(input.proc);
    let mut proc_cwd_lazy: Option<CwdState> = None;
    let vscode_ext_hint = if input.real_host == "VS Code" {
        detect_vscode_extension_hint(input.proc, None)
    } else {
        None
    };

    let mut scored: Vec<CandidateCorrelationScore> = Vec::new();
    for cfg in candidates {
        let exe_args_matched = exe_args_and_env_match(input, &proc_id, cfg, cache);
        let name_matched = cfg_matches_any_stem(cfg, &proc_stems);

        // Unrelated configs that match neither exe/args nor server/package name do not enter tie races.
        if !exe_args_matched && !name_matched {
            continue;
        }

        let proc_cwd =
            proc_cwd_lazy.get_or_insert_with(|| derive_proc_cwd_state_cached(input.proc, cache));
        let cfg_cwd = match &cfg.cwd_state {
            CwdState::Known(p) => CwdState::Known(cache.canonicalize_or_keep(p)),
            CwdState::Global => CwdState::Global,
            CwdState::Unknown => CwdState::Unknown,
        };
        let (cwd_pts, cwd_matched) = score_cwd_pair(proc_cwd, &cfg_cwd);
        let host_matched = input.real_host != "Unknown"
            && host_matches_client_with_hint(input.real_host, cfg.client, vscode_ext_hint);
        let host_pts = if host_matched { 20 } else { 0 };
        let exe_pts = if exe_args_matched { 45 } else { 0 };
        let name_pts = if name_matched { 10 } else { 0 };

        let raw_score = exe_pts + cwd_pts + host_pts + name_pts;
        let mut clamped = raw_score.clamp(0, 100) as u8;
        let mut capped_by_unreadable_env = false;
        if !input.env_readable && cfg.has_non_tier1_env {
            if clamped > 89 {
                clamped = 89;
            }
            capped_by_unreadable_env = true;
        }

        scored.push(CandidateCorrelationScore {
            client: cfg.client,
            server_name: cfg.server_name.clone(),
            score: raw_score,
            clamped_score: clamped,
            exe_args_matched,
            cwd_matched,
            host_matched,
            name_matched,
            capped_by_unreadable_env,
        });
    }

    finalize_correlation_decision(scored, input.real_host, vscode_ext_hint)
}

fn finalize_correlation_decision(
    mut scored: Vec<CandidateCorrelationScore>,
    real_host: &str,
    vscode_ext_hint: Option<ClientId>,
) -> CorrelationDecision {
    let prefer_native_vscode = real_host == "VS Code" && vscode_ext_hint.is_none();
    scored.sort_by(|a, b| {
        b.clamped_score
            .cmp(&a.clamped_score)
            .then_with(|| b.exe_args_matched.cmp(&a.exe_args_matched))
            .then_with(|| b.host_matched.cmp(&a.host_matched))
            .then_with(|| b.cwd_matched.cmp(&a.cwd_matched))
            .then_with(|| {
                if prefer_native_vscode {
                    (a.client != ClientId::VsCode).cmp(&(b.client != ClientId::VsCode))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| a.client.slug().cmp(b.client.slug()))
            .then_with(|| a.server_name.cmp(&b.server_name))
    });

    if scored.is_empty() || scored[0].clamped_score == 0 {
        return CorrelationDecision {
            status: CorrelationStatus::Unmatched,
            winner: None,
            runner_up: None,
            scores: scored,
        };
    }

    let top1 = scored[0].clone();
    let top2 = scored.get(1).cloned();

    let status = if let Some(ref second) = top2 {
        let has_close_competitor = if prefer_native_vscode && top1.client == ClientId::VsCode {
            // Without extension-specific evidence, an identical Cline/RooCode definition must not
            // erase native VS Code attribution; only a non-extension competitor can make it ambiguous.
            scored[1..].iter().any(|cand| {
                !is_vscode_extension_client(cand.client)
                    && cand.clamped_score > 0
                    && top1.clamped_score.saturating_sub(cand.clamped_score) <= 10
            })
        } else {
            second.clamped_score > 0
                && top1.clamped_score.saturating_sub(second.clamped_score) <= 10
        };
        if has_close_competitor {
            CorrelationStatus::Ambiguous
        } else {
            band_for_winner(&top1)
        }
    } else {
        band_for_winner(&top1)
    };

    CorrelationDecision {
        status,
        winner: Some(top1),
        runner_up: top2,
        scores: scored,
    }
}

fn band_for_winner(top: &CandidateCorrelationScore) -> CorrelationStatus {
    if top.clamped_score < 60 {
        CorrelationStatus::Ambiguous
    } else if top.clamped_score >= 90
        && top.exe_args_matched
        && top.cwd_matched
        && top.host_matched
        && !top.capped_by_unreadable_env
    {
        CorrelationStatus::Exact
    } else {
        CorrelationStatus::Strong
    }
}

fn score_cwd_pair(proc_cwd: &CwdState, cfg_cwd: &CwdState) -> (i32, bool) {
    match (proc_cwd, cfg_cwd) {
        (CwdState::Unknown, _) | (_, CwdState::Unknown) => (-15, false),
        (CwdState::Known(a), CwdState::Known(b)) if a == b => (25, true),
        (CwdState::Global, CwdState::Global) => (25, true),
        // Global configs spawned by an IDE inside a workspace cannot earn Exact (+25),
        // but stay Strong (0) so single merged cards still work without workspace mismatch.
        (CwdState::Known(_), CwdState::Global) => (0, false),
        (CwdState::Known(_), CwdState::Known(_)) | (CwdState::Global, CwdState::Known(_)) => {
            (-40, false)
        }
    }
}

fn derive_proc_cwd_state_cached(proc: &RawProcess, cache: &mut PathResolutionCache) -> CwdState {
    match proc.cwd.as_deref().map(str::trim) {
        None | Some("") => CwdState::Unknown,
        Some("/") => CwdState::Global,
        Some(p) => CwdState::Known(cache.canonicalize_or_keep(p)),
    }
}

fn extract_cwd_flag_from_args(args: &[String]) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        for prefix in ["--cwd=", "--path=", "--workspace="] {
            if let Some(val) = arg.strip_prefix(prefix) {
                if !val.trim().is_empty() {
                    return Some(val.trim().to_string());
                }
            }
        }
        if arg == "--cwd" || arg == "--path" || arg == "--workspace" {
            if let Some(val) = iter.next() {
                if !val.trim().is_empty() {
                    return Some(val.trim().to_string());
                }
            }
        }
    }
    None
}

fn exe_args_and_env_match(
    input: &ProcessCorrelationInput<'_>,
    proc_id: &PreparedProcessIdentity,
    cfg: &CorrelationConfigCandidate,
    cache: &mut PathResolutionCache,
) -> bool {
    if input.env_readable {
        if let (Some(efp), Some(pfp)) = (
            cfg.expected_fingerprint.as_deref(),
            input.process_fingerprint,
        ) {
            if efp != pfp {
                return false;
            }
        }
        if !cfg.env_pairs.is_empty() {
            use secrecy::ExposeSecret;
            let mut proc_env_map: HashMap<&str, &str> = HashMap::new();
            for (k, v) in &input.proc.env_pairs_redacted_handle {
                proc_env_map.insert(k.as_str(), v.expose_secret());
            }
            for (ck, cv) in &cfg.env_pairs {
                if proc_env_map.get(ck.as_str()).copied() != Some(cv.as_str()) {
                    return false;
                }
            }
        }
    }

    let Some(cfg_cmd) = cfg
        .command
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };

    let mut cfg_canon_exe = if cfg_cmd.contains('/') {
        cache.canonicalize_or_keep(cfg_cmd)
    } else {
        cfg_cmd.to_string()
    };
    let mut cfg_interp_canon: Option<String> = None;
    let mut cfg_resolved_on_disk = false;

    if !input.path_entries.is_empty() || cfg_cmd.contains('/') {
        if let Ok((resolved_canon, resolved_interp)) =
            cache.resolve_exec_paths_only(cfg_cmd, input.path_entries)
        {
            cfg_canon_exe = resolved_canon;
            cfg_interp_canon = resolved_interp;
            cfg_resolved_on_disk = true;
        }
    }

    let cfg_cmd_base = file_name_lower(cfg_cmd);
    let exe_direct_match = proc_id.canon_exe == cfg_canon_exe
        || cfg_interp_canon
            .as_deref()
            .is_some_and(|ci| ci == proc_id.canon_exe)
        || proc_id
            .interp_canon
            .as_deref()
            .is_some_and(|pi| pi == cfg_canon_exe)
        || (!cfg_cmd.contains('/')
            && !cfg_resolved_on_disk
            && input.path_entries.is_empty()
            && !cfg_cmd_base.is_empty()
            && cfg_cmd_base == proc_id.exe_base);

    let runner_bridge_match = !exe_direct_match
        && is_package_runner_for_runtime(&cfg_cmd_base, &proc_id.exe_base)
        && !cfg.args.is_empty();

    if !exe_direct_match && !runner_bridge_match {
        return false;
    }

    semantic_args_match(input.proc, cfg_cmd, &cfg.args, runner_bridge_match, cache)
}

fn exe_args_match_prepared(
    proc: &RawProcess,
    fp: Option<&str>,
    env_readable: bool,
    proc_id: &PreparedProcessIdentity,
    cfg: &PreparedConfigCandidate<'_>,
    cache: &mut PathResolutionCache,
) -> bool {
    if env_readable {
        if let (Some(efp), Some(pfp)) = (cfg.expected_fingerprint, fp) {
            if efp != pfp {
                return false;
            }
        }
    }

    let Some(cfg_cmd) = cfg.cfg_cmd else {
        return false;
    };

    let exe_direct_match = proc_id.canon_exe == cfg.cfg_canon_exe
        || cfg
            .cfg_interp_canon
            .as_deref()
            .is_some_and(|ci| ci == proc_id.canon_exe)
        || (!cfg_cmd.contains('/')
            && !cfg.cfg_resolved_on_disk
            && !cfg.cfg_cmd_base.is_empty()
            && cfg.cfg_cmd_base == proc_id.exe_base);

    let runner_bridge_match = !exe_direct_match
        && is_package_runner_for_runtime(&cfg.cfg_cmd_base, &proc_id.exe_base)
        && !cfg.args_empty;

    if !exe_direct_match && !runner_bridge_match {
        return false;
    }

    semantic_args_match_prepared(
        proc,
        cfg_cmd,
        &cfg.semantic_cfg_args,
        runner_bridge_match,
        cache,
    )
}

fn is_package_runner_for_runtime(runner_base: &str, runtime_base: &str) -> bool {
    match runner_base {
        "npx" | "pnpm" | "yarn" => runtime_base == "node" || runtime_base == "nodejs",
        "bunx" => runtime_base == "bun" || runtime_base == "node",
        "uvx" | "uv" | "pipx" => runtime_base == "python" || runtime_base.starts_with("python3"),
        _ => false,
    }
}

fn semantic_args_match(
    proc: &RawProcess,
    cfg_cmd: &str,
    cfg_args: &[String],
    runner_bridge: bool,
    cache: &mut PathResolutionCache,
) -> bool {
    let proc_tail = strip_leading_argv0(&proc.args, &proc.exe_path, cfg_cmd);

    let semantic_cfg_args: Vec<&String> = cfg_args
        .iter()
        .filter(|a| !matches!(a.as_str(), "-y" | "--yes" | "dlx" | "--from"))
        .collect();

    if semantic_cfg_args.is_empty() {
        let proc_has_script_arg = proc_tail.iter().any(|a| is_entrypoint_arg(a));
        return !proc_has_script_arg;
    }

    for ca in &semantic_cfg_args {
        let matched = proc_tail
            .iter()
            .any(|pa| arg_semantically_equals(pa, ca, None, runner_bridge, cache));
        if !matched {
            return false;
        }
    }

    // Reject if the live process runs a different script entrypoint that wasn't part of cfg_args.
    for pa in proc_tail {
        if is_entrypoint_arg(pa)
            && !semantic_cfg_args
                .iter()
                .any(|ca| arg_semantically_equals(pa, ca, None, runner_bridge, cache))
        {
            return false;
        }
    }

    true
}

fn semantic_args_match_prepared(
    proc: &RawProcess,
    cfg_cmd: &str,
    semantic_cfg_args: &[(&str, Option<String>)],
    runner_bridge: bool,
    cache: &mut PathResolutionCache,
) -> bool {
    let proc_tail = strip_leading_argv0(&proc.args, &proc.exe_path, cfg_cmd);

    if semantic_cfg_args.is_empty() {
        let proc_has_script_arg = proc_tail.iter().any(|a| is_entrypoint_arg(a));
        return !proc_has_script_arg;
    }

    for (ca, ca_canon) in semantic_cfg_args {
        let matched = proc_tail
            .iter()
            .any(|pa| arg_semantically_equals(pa, ca, ca_canon.as_deref(), runner_bridge, cache));
        if !matched {
            return false;
        }
    }

    for pa in proc_tail {
        if is_entrypoint_arg(pa)
            && !semantic_cfg_args.iter().any(|(ca, ca_canon)| {
                arg_semantically_equals(pa, ca, ca_canon.as_deref(), runner_bridge, cache)
            })
        {
            return false;
        }
    }

    true
}

fn strip_leading_argv0<'a>(proc_args: &'a [String], exe_path: &str, cfg_cmd: &str) -> &'a [String] {
    let Some(first) = proc_args.first() else {
        return proc_args;
    };
    let f_base = file_name_lower(first);
    let exe_base = file_name_lower(exe_path);
    let cfg_base = file_name_lower(cfg_cmd);
    if first == exe_path
        || first == cfg_cmd
        || (!f_base.is_empty() && (f_base == exe_base || f_base == cfg_base))
    {
        &proc_args[1..]
    } else {
        proc_args
    }
}

fn is_entrypoint_arg(arg: &str) -> bool {
    let lower = arg.trim().to_ascii_lowercase();
    if lower.starts_with('-') {
        return false;
    }
    lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".ts")
        || lower.ends_with(".py")
        || lower.ends_with(".sh")
}

fn arg_semantically_equals(
    proc_arg: &str,
    cfg_arg: &str,
    cfg_arg_canon: Option<&str>,
    runner_bridge: bool,
    cache: &mut PathResolutionCache,
) -> bool {
    if proc_arg == cfg_arg {
        return true;
    }
    if proc_arg.contains('/') && cfg_arg.contains('/') {
        let cp = cache.canonicalize_or_keep(proc_arg);
        let cc_owned;
        let cc = match cfg_arg_canon {
            Some(c) => c,
            None => {
                cc_owned = cache.canonicalize_or_keep(cfg_arg);
                cc_owned.as_str()
            }
        };
        if cp == cc {
            return true;
        }
    }
    if runner_bridge {
        let pkg_norm = cfg_arg.trim().to_ascii_lowercase();
        let pa_norm = proc_arg.trim().to_ascii_lowercase();
        if !pkg_norm.is_empty() && pa_norm.contains(&pkg_norm) {
            return true;
        }
        if let (Some(ps), Some(cs)) = (
            normalize_server_stem(proc_arg),
            normalize_server_stem(cfg_arg),
        ) {
            if ps == cs {
                return true;
            }
        }
    }
    false
}

fn extract_process_stems(proc: &RawProcess) -> HashSet<String> {
    let mut stems = HashSet::new();
    let mut push_raw = |raw: &str| {
        if let Some(stem) = normalize_server_stem(raw) {
            stems.insert(stem);
        }
        let simple = simple_name_norm(raw);
        if !simple.is_empty() && !is_generic_stem(&simple) && !raw.trim().starts_with('-') {
            stems.insert(simple);
        }
    };

    if let Some(h) = detect_heuristic_mcp_name(proc) {
        push_raw(&h);
    }
    push_raw(&proc.comm);
    push_raw(&proc.exe_path);
    for arg in &proc.args {
        if !arg.starts_with('-') {
            push_raw(arg);
        }
    }
    stems
}

fn build_cfg_stems(server_name: &str) -> HashSet<String> {
    let mut cfg_stems = HashSet::new();
    if let Some(stem) = normalize_server_stem(server_name) {
        cfg_stems.insert(stem);
    }
    let simple = simple_name_norm(server_name);
    if !simple.is_empty() && !is_generic_stem(&simple) && !server_name.trim().starts_with('-') {
        cfg_stems.insert(simple);
    }
    cfg_stems
}

fn cfg_matches_any_stem(cfg: &CorrelationConfigCandidate, proc_stems: &HashSet<String>) -> bool {
    let cfg_stems = build_cfg_stems(&cfg.server_name);
    cfg_stems.iter().any(|cs| proc_stems.contains(cs))
}

fn simple_name_norm(raw: &str) -> String {
    let trimmed = raw.trim();
    let base = if trimmed.contains('/') || trimmed.contains('\\') {
        Path::new(trimmed)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(trimmed)
    } else {
        trimmed
    };
    let lower = base.to_ascii_lowercase();
    let stripped = lower
        .strip_suffix(".mjs")
        .or_else(|| lower.strip_suffix(".cjs"))
        .or_else(|| lower.strip_suffix(".js"))
        .or_else(|| lower.strip_suffix(".ts"))
        .or_else(|| lower.strip_suffix(".py"))
        .or_else(|| lower.strip_suffix(".sh"))
        .unwrap_or(&lower);
    stripped.replace('_', "-")
}

fn canonicalize_path_or_keep(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    std::fs::canonicalize(trimmed)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| trimmed.to_string())
}

#[allow(clippy::too_many_arguments)]
fn match_configured_server_prepared<'a>(
    proc: &RawProcess,
    proc_canon_exe: &str,
    fp: Option<&str>,
    real_host: &str,
    by_pid: &HashMap<u32, &RawProcess>,
    configured: &'a [ConfiguredServer],
    prepared: &[PreparedConfigCandidate<'a>],
    cache: &mut PathResolutionCache,
) -> Option<&'a ConfiguredServer> {
    let vscode_ext_hint = if real_host == "VS Code" {
        detect_vscode_extension_hint(proc, Some(by_pid))
    } else {
        None
    };
    let prefer_native_vscode = real_host == "VS Code" && vscode_ext_hint.is_none();
    let filter_by_host =
        |client: ClientId| real_host == "Unknown" || real_host_matches_client(real_host, client);

    // 1. Exact fingerprint match wins unconditionally (scoped to real_host if known).
    if let Some(pfp) = fp {
        let mut exact_matches: Vec<&'a ConfiguredServer> = configured
            .iter()
            .filter(|c| filter_by_host(c.client))
            .filter(|c| c.expected_fingerprint.as_deref() == Some(pfp))
            .collect();
        if !exact_matches.is_empty() {
            if let Some(ext) = vscode_ext_hint {
                if let Some(ext_match) = exact_matches.iter().find(|c| c.client == ext) {
                    return Some(*ext_match);
                }
            }
            if prefer_native_vscode {
                if let Some(native_match) =
                    exact_matches.iter().find(|c| c.client == ClientId::VsCode)
                {
                    return Some(*native_match);
                }
            }
            return exact_matches.drain(..).next();
        }
    }

    // 2. Deterministic 0..100 correlation scorer using precomputed candidates + bounded path cache.
    if !prepared.iter().any(|p| filter_by_host(p.client)) {
        return None;
    }

    let env_readable = !proc.env_pairs_redacted_handle.is_empty();
    let proc_exe_base = file_name_lower(proc_canon_exe);
    let proc_id = PreparedProcessIdentity {
        canon_exe: proc_canon_exe.to_string(),
        exe_base: proc_exe_base,
        interp_canon: None,
    };
    let proc_stems = extract_process_stems(proc);
    let mut proc_cwd_lazy: Option<CwdState> = None;

    let mut scored: Vec<(usize, CandidateCorrelationScore)> = Vec::new();
    for cand in prepared {
        if !filter_by_host(cand.client) {
            continue;
        }
        let exe_args_matched =
            exe_args_match_prepared(proc, fp, env_readable, &proc_id, cand, cache);
        let name_matched = cand.cfg_stems.iter().any(|cs| proc_stems.contains(cs));
        if !exe_args_matched && !name_matched {
            continue;
        }

        let proc_cwd =
            proc_cwd_lazy.get_or_insert_with(|| derive_proc_cwd_state_cached(proc, cache));
        let (cwd_pts, cwd_matched) = score_cwd_pair(proc_cwd, &cand.cfg_cwd_canon);
        let host_matched = real_host != "Unknown"
            && host_matches_client_with_hint(real_host, cand.client, vscode_ext_hint);
        let host_pts = if host_matched { 20 } else { 0 };
        let exe_pts = if exe_args_matched { 45 } else { 0 };
        let name_pts = if name_matched { 10 } else { 0 };

        let raw_score = exe_pts + cwd_pts + host_pts + name_pts;
        let mut clamped = raw_score.clamp(0, 100) as u8;
        let mut capped_by_unreadable_env = false;
        if !env_readable && cand.has_non_tier1_env {
            if clamped > 89 {
                clamped = 89;
            }
            capped_by_unreadable_env = true;
        }

        scored.push((
            cand.idx,
            CandidateCorrelationScore {
                client: cand.client,
                server_name: cand.server_name.to_string(),
                score: raw_score,
                clamped_score: clamped,
                exe_args_matched,
                cwd_matched,
                host_matched,
                name_matched,
                capped_by_unreadable_env,
            },
        ));
    }

    if scored.is_empty() {
        return None;
    }

    scored.sort_by(|(_, a), (_, b)| {
        b.clamped_score
            .cmp(&a.clamped_score)
            .then_with(|| b.exe_args_matched.cmp(&a.exe_args_matched))
            .then_with(|| b.host_matched.cmp(&a.host_matched))
            .then_with(|| b.cwd_matched.cmp(&a.cwd_matched))
            .then_with(|| {
                if prefer_native_vscode {
                    (a.client != ClientId::VsCode).cmp(&(b.client != ClientId::VsCode))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| a.client.slug().cmp(b.client.slug()))
            .then_with(|| a.server_name.cmp(&b.server_name))
    });

    let (winner_idx, top1) = &scored[0];
    if top1.clamped_score == 0 {
        return None;
    }
    let status = if let Some((_, second)) = scored.get(1) {
        let has_close_competitor = if prefer_native_vscode && top1.client == ClientId::VsCode {
            scored[1..].iter().any(|(_, cand)| {
                !is_vscode_extension_client(cand.client)
                    && cand.clamped_score > 0
                    && top1.clamped_score.saturating_sub(cand.clamped_score) <= 10
            })
        } else {
            second.clamped_score > 0
                && top1.clamped_score.saturating_sub(second.clamped_score) <= 10
        };
        if has_close_competitor {
            CorrelationStatus::Ambiguous
        } else {
            band_for_winner(top1)
        }
    } else {
        band_for_winner(top1)
    };

    match status {
        CorrelationStatus::Exact | CorrelationStatus::Strong => Some(&configured[*winner_idx]),
        _ => None,
    }
}

pub(crate) fn detect_heuristic_mcp_name(proc: &RawProcess) -> Option<String> {
    let known_patterns = [
        ("chrome-devtools-mcp", "chrome-devtools"),
        ("playwright-mcp", "playwright"),
        ("puppeteer-mcp", "puppeteer"),
        ("claude-mem", "claude-mem"),
        ("codegraph", "codegraph"),
        ("context-monitor", "context-monitor"),
        ("context7", "context7"),
        ("node_repl", "node_repl"),
        ("node-repl", "node_repl"),
    ];
    let joined_args = proc.args.join(" ").to_ascii_lowercase();
    let exe_lower = proc.exe_path.to_ascii_lowercase();
    let comm_lower = proc.comm.to_ascii_lowercase();

    for (pat, canonical) in known_patterns {
        if joined_args.contains(pat) || exe_lower.contains(pat) || comm_lower.contains(pat) {
            return Some(canonical.to_string());
        }
    }

    // Generic MCP script/binary patterns.
    for token in proc
        .args
        .iter()
        .chain(std::iter::once(&proc.exe_path))
        .chain(std::iter::once(&proc.comm))
    {
        let base = file_name_lower(token);
        let stem = base
            .strip_suffix(".mjs")
            .or_else(|| base.strip_suffix(".cjs"))
            .or_else(|| base.strip_suffix(".js"))
            .or_else(|| base.strip_suffix(".ts"))
            .or_else(|| base.strip_suffix(".py"))
            .unwrap_or(&base);
        if base.is_empty() || base.contains("mcp-pulse") || base.contains("mcppulse") {
            continue;
        }
        if stem.ends_with("-mcp")
            || stem.ends_with("_mcp")
            || stem.starts_with("mcp-")
            || stem.starts_with("mcp_")
            || stem.contains("-mcp-")
            || token.contains("@modelcontextprotocol/")
        {
            return Some(stem.to_string());
        }
    }

    None
}

/// Infers transport from declared config first; NEVER misclassifies a stdio process
/// carrying `--port` as `HttpOrSse` (`F-09`, `SPEC_V2_3.md`).
pub fn infer_transport(proc: &RawProcess, cfg: Option<&ConfiguredServer>) -> McpTransport {
    if let Some(c) = cfg {
        if c.url.as_deref().is_some_and(|u| !u.trim().is_empty()) {
            return McpTransport::HttpOrSse;
        }
        if c.command
            .as_deref()
            .is_some_and(|cmd| !cmd.trim().is_empty())
        {
            return McpTransport::Stdio;
        }
    }

    let mut iter = proc.args.iter().map(|a| a.trim().to_ascii_lowercase());
    while let Some(arg) = iter.next() {
        if matches!(
            arg.as_str(),
            "--sse"
                | "--http"
                | "--transport=sse"
                | "--transport=http"
                | "--transport=streamable-http"
                | "--transport=streamablehttp"
        ) {
            return McpTransport::HttpOrSse;
        }
        if arg == "--transport" {
            if let Some(next) = iter.next() {
                if matches!(
                    next.as_str(),
                    "sse" | "http" | "streamable-http" | "streamablehttp"
                ) {
                    return McpTransport::HttpOrSse;
                }
            }
        }
    }

    if proc.env_pairs_redacted_handle.iter().any(|(k, v)| {
        use secrecy::ExposeSecret;
        k.eq_ignore_ascii_case("MCP_TRANSPORT")
            && matches!(
                v.expose_secret().trim().to_ascii_lowercase().as_str(),
                "sse" | "http" | "streamable-http" | "streamablehttp"
            )
    }) {
        return McpTransport::HttpOrSse;
    }

    McpTransport::Stdio
}

fn is_shared_daemon_name(server_name: &str, proc: &RawProcess) -> bool {
    let lower = server_name.to_ascii_lowercase();
    lower.contains("claude-mem")
        || proc
            .args
            .iter()
            .any(|a| a.to_ascii_lowercase().contains("claude-mem"))
}

pub fn is_mcp_pulse_self(proc: &RawProcess) -> bool {
    let exe = proc.exe_path.to_ascii_lowercase();
    let comm = proc.comm.to_ascii_lowercase();
    exe.contains("mcp-pulse")
        || exe.contains("mcp-pulsed")
        || exe.contains("mcppulse")
        || comm.contains("mcp-pulse")
        || comm.contains("mcp-pulsed")
}

fn is_ai_host_or_wrapper(proc: &RawProcess) -> bool {
    is_protected_ai_host_fields(&proc.exe_path, &proc.comm, &proc.args)
}

fn collect_all_ancestors(
    proc: &RawProcess,
    by_pid: &HashMap<u32, &RawProcess>,
    lineage: &LineageTracker,
) -> Vec<u32> {
    let mut out = Vec::new();
    let mut cur_ppid = proc.ppid;
    let mut cur_pid = proc.pid;
    let mut cur_start = proc.start_abstime;

    for _ in 0..32 {
        if cur_ppid > 1 && cur_ppid != cur_pid && !out.contains(&cur_ppid) {
            out.push(cur_ppid);
            if let Some(&parent) = by_pid.get(&cur_ppid) {
                cur_pid = parent.pid;
                cur_start = parent.start_abstime;
                cur_ppid = parent.ppid;
                continue;
            }
        }
        let tracked = lineage.ancestor_pids(cur_pid, cur_start);
        for apid in tracked {
            if !out.contains(&apid) {
                out.push(apid);
            }
        }
        break;
    }

    out
}

fn evaluate_chromium_attribution(
    procs: &[RawProcess],
    by_pid: &HashMap<u32, &RawProcess>,
    lineage: &LineageTracker,
    mcp_root_set: &HashSet<u32>,
) -> HashMap<u32, u32> {
    let mut browser_decision: HashMap<u32, Option<u32>> = HashMap::new();

    for proc in procs {
        if is_chromium_family(proc) && !is_chromium_helper(proc) {
            let owner = classify_chromium_browser(proc, by_pid, lineage, mcp_root_set);
            browser_decision.insert(proc.pid, owner);
        }
    }

    let mut result = HashMap::new();
    for proc in procs {
        if !is_chromium_family(proc) {
            continue;
        }
        if !is_chromium_helper(proc) {
            if let Some(Some(owner)) = browser_decision.get(&proc.pid) {
                result.insert(proc.pid, *owner);
            }
            continue;
        }

        // For Chromium Helper / Renderer: walk ancestor chain to find nearest Chromium browser root.
        let ancestors = collect_all_ancestors(proc, by_pid, lineage);
        let mut resolved: Option<u32> = None;
        let mut saw_browser_ancestor = false;
        for apid in &ancestors {
            if let Some(decision) = browser_decision.get(apid) {
                saw_browser_ancestor = true;
                resolved = *decision;
                break;
            }
        }

        if !saw_browser_ancestor {
            // Fallback when helper's browser root already exited: evaluate helper directly.
            resolved = classify_chromium_browser(proc, by_pid, lineage, mcp_root_set);
        }

        if let Some(owner) = resolved {
            result.insert(proc.pid, owner);
        }
    }

    result
}

fn classify_chromium_browser(
    proc: &RawProcess,
    by_pid: &HashMap<u32, &RawProcess>,
    lineage: &LineageTracker,
    mcp_root_set: &HashSet<u32>,
) -> Option<u32> {
    // 1. Must have an MCP root anywhere in its ancestor chain.
    let ancestors = collect_all_ancestors(proc, by_pid, lineage);
    let owner_mcp = ancestors
        .into_iter()
        .find(|apid| mcp_root_set.contains(apid))?;

    // 2. Must explicitly carry --headless or --headless=*.
    if !has_headless_flag(&proc.args) {
        return None;
    }

    // 3. Must carry an ephemeral --user-data-dir; absent or persistent profile is STRICTLY excluded.
    let udd = extract_user_data_dir(&proc.args)?;
    if !is_ephemeral_user_data_dir(&udd) {
        return None;
    }

    Some(owner_mcp)
}

fn is_chromium_family(proc: &RawProcess) -> bool {
    let exe = proc.exe_path.to_ascii_lowercase();
    let comm = proc.comm.to_ascii_lowercase();
    let exe_base = file_name_lower(&proc.exe_path);

    if exe.contains("chrome-devtools-mcp") {
        return false;
    }

    exe.contains("/google chrome")
        || exe.contains("/chromium")
        || exe.contains("/microsoft edge")
        || exe.contains("/brave browser")
        || exe.contains("chrome helper")
        || exe.contains("chromium helper")
        || comm.contains("chromium")
        || comm.contains("google chrome")
        || comm.contains("brave browser")
        || comm.contains("microsoft edge")
        || matches!(
            exe_base.as_str(),
            "chrome"
                | "chromium"
                | "google chrome"
                | "google chrome beta"
                | "google chrome canary"
                | "microsoft edge"
                | "brave browser"
                | "msedge"
        )
}

/// Returns `true` if `proc` is a persistent user browser (or non-ephemeral Chromium)
/// that MUST NEVER be reaped as an orphan MCP worker.
pub fn is_persistent_chromium(proc: &RawProcess) -> bool {
    if !is_chromium_family(proc) {
        return false;
    }
    if !has_headless_flag(&proc.args) {
        return true;
    }
    match extract_user_data_dir(&proc.args) {
        Some(udd) => !is_ephemeral_user_data_dir(&udd),
        None => true,
    }
}

/// Returns `true` when `proc` has an MCP server command/arg/env signature
/// and is NOT mcp-pulse itself, a system process, an AI host, or persistent Chrome.
pub fn is_reapable_mcp_fingerprint(proc: &RawProcess) -> bool {
    if is_mcp_pulse_self(proc)
        || is_system_process(proc)
        || is_protected_ai_host_fields(&proc.exe_path, &proc.comm, &proc.args)
        || is_persistent_chromium(proc)
    {
        return false;
    }
    detect_heuristic_mcp_name(proc).is_some()
        || proc
            .env_pairs_redacted_handle
            .iter()
            .any(|(k, _)| k.starts_with("MCP_") && k != "MCP_PULSE_BROKER_EPOCH")
}

fn is_chromium_helper(proc: &RawProcess) -> bool {
    let exe = proc.exe_path.to_ascii_lowercase();
    let comm = proc.comm.to_ascii_lowercase();
    proc.args.iter().any(|a| a.starts_with("--type="))
        || exe.contains(" helper")
        || comm.contains(" helper")
}

fn has_headless_flag(args: &[String]) -> bool {
    args.iter()
        .any(|a| a == "--headless" || a.starts_with("--headless="))
}

fn extract_user_data_dir(args: &[String]) -> Option<String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if let Some(rest) = arg.strip_prefix("--user-data-dir=") {
            return Some(rest.to_string());
        }
        if arg == "--user-data-dir" {
            return iter.next().cloned();
        }
    }
    None
}

fn is_ephemeral_user_data_dir(dir: &str) -> bool {
    let trimmed = dir.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("/library/application support/")
        || lower.starts_with("~/library/application support/")
    {
        return false;
    }

    // Exclude persistent home dotdirs such as ~/.chrome-debug-profile or /Users/<name>/.profile
    if trimmed.starts_with("~/") {
        return false;
    }
    if let Some(after_users) = trimmed.strip_prefix("/Users/") {
        if let Some((_, rest)) = after_users.split_once('/') {
            if rest.starts_with('.') {
                return false;
            }
        }
    }

    if trimmed == "/tmp"
        || trimmed.starts_with("/tmp/")
        || trimmed == "/private/tmp"
        || trimmed.starts_with("/private/tmp/")
        || trimmed.starts_with("/var/folders/")
        || trimmed.starts_with("/private/var/folders/")
    {
        return true;
    }

    if let Ok(tmpdir) = std::env::var("TMPDIR") {
        let tmp_norm = tmpdir.trim_end_matches('/');
        if !tmp_norm.is_empty()
            && !tmp_norm
                .to_ascii_lowercase()
                .contains("/library/application support/")
            && (trimmed == tmp_norm || trimmed.starts_with(&format!("{tmp_norm}/")))
        {
            return true;
        }
    }

    false
}

fn classify_ai_host_or_runtime(proc: &RawProcess) -> Option<(String, bool)> {
    let exe_lower = proc.exe_path.to_ascii_lowercase();
    let comm_lower = proc.comm.to_ascii_lowercase();
    let base = file_name_lower(&proc.exe_path);

    // Special protected host: opencode-cli serve
    if (base.contains("opencode") || comm_lower.contains("opencode"))
        && proc.args.iter().any(|a| a == "serve")
    {
        return Some(("opencode-cli serve".to_string(), true));
    }

    if let Some(bundled_host) = identify_bundled_ai_host(&proc.exe_path) {
        return Some((bundled_host.to_string(), true));
    }

    if exe_lower.contains("/antigravity.app/")
        || exe_lower.contains("/antigravity ide.app/")
        || exe_lower.contains("/.gemini/bin/agy")
        || base == "antigravity"
        || (base == "agy" && exe_lower.contains("/.gemini/"))
    {
        return Some(("Antigravity".to_string(), true));
    }
    if exe_lower.contains("/opencode.app/") || base == "opencode" || base == "opencode-cli" {
        return Some(("OpenCode".to_string(), true));
    }
    if exe_lower.contains("/claude.app/") || base == "claude" {
        return Some(("Claude".to_string(), true));
    }
    if exe_lower.contains("/codex.app/") || base == "codex" {
        return Some(("Codex".to_string(), true));
    }
    if base == "hermes" || comm_lower == "hermes" {
        return Some(("Hermes".to_string(), true));
    }
    if exe_lower.contains("/lm studio.app/") || base == "lms" {
        return Some(("LM Studio".to_string(), false));
    }
    if exe_lower.contains("/docker.app/") || base == "dockerd" || base == "com.docker.backend" {
        return Some(("Docker".to_string(), false));
    }

    // Standalone Node / Bun / Python runtimes outside .app bundles.
    if !exe_lower.contains(".app/") {
        if base == "node" {
            return Some(("Node.js".to_string(), false));
        }
        if base == "bun" {
            return Some(("Bun".to_string(), false));
        }
        if base == "python" || base.starts_with("python3") {
            return Some(("Python".to_string(), false));
        }
    }

    None
}

pub fn is_system_process(proc: &RawProcess) -> bool {
    proc.uid == 0
        || proc.pid <= 1
        || proc.exe_path.starts_with("/System/")
        || proc.comm == "kernel_task"
        || proc.comm == "launchd"
}

pub fn extract_outermost_app_bundle(exe_path: &str) -> Option<(String, String)> {
    extract_outermost_app_root(exe_path)
}

fn basename_or_comm(exe_path: &str, comm: &str) -> String {
    Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| comm.to_string())
}

fn file_name_lower(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

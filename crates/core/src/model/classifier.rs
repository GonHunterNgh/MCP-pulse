use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::ClientId;
use crate::macos::bundle::{extract_outermost_app_root, identify_bundled_ai_host};
use crate::macos::fd_probe::{FdProbeCapabilities, FdSummary};
use crate::macos::proc_collect::RawProcess;
use crate::model::catalog_vi::describe_server;
use crate::model::fingerprint::{compute_fingerprint, compute_logical_fingerprint};
use crate::model::orphan::{LineageTracker, OrphanVerdict};
pub use crate::model::ClassifyOptions;
use crate::model::{
    AiHostGroup, ClassifiedProcess, ClassifiedSnapshot, ConfiguredServer, McpGroup, McpStatus,
    McpTransport, UserAppGroup,
};
use crate::policy::denylist::is_protected_ai_host_fields;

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

    let mut raw_candidates: Vec<McpRootCandidate<'_>> = Vec::new();
    for proc in procs {
        if is_mcp_pulse_self(proc) || is_ai_host_or_wrapper(proc) || is_chromium_family(proc) {
            continue;
        }
        let fp = compute_fingerprint(
            &proc.exe_path,
            &proc.args,
            proc.cwd.as_deref(),
            &proc.env_pairs_redacted_handle,
            &options.salt,
        );
        let logical_fp = compute_logical_fingerprint(
            &proc.exe_path,
            &proc.args,
            &proc.env_pairs_redacted_handle,
            &options.salt,
        );
        let real_host = resolve_real_host(proc, &by_pid, lineage);

        if let Some(cfg) = match_configured_server(proc, &fp, &real_host, configured) {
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
        || exe_lower.contains("/chatgpt.app/")
        || base == "codex"
        || comm_lower == "codex"
        || comm_lower.starts_with("codex helper")
    {
        return Some("Codex");
    }

    if exe_lower.contains("/visual studio code.app/")
        || exe_lower.contains("/code helper")
        || comm_lower.starts_with("code helper")
        || ((base == "code" || comm_lower == "code")
            && (exe_lower.contains("visual studio code") || exe_lower.contains("/code.app/")))
    {
        return Some("VS Code");
    }

    None
}

fn real_host_matches_client(real_host: &str, client: ClientId) -> bool {
    match real_host {
        "OpenCode" => matches!(client, ClientId::OpenCodeJsonc | ClientId::OpenCodeJson),
        "Antigravity" => client == ClientId::Antigravity,
        "Hermes" => client == ClientId::Hermes,
        "Claude" => matches!(client, ClientId::ClaudeDesktop | ClientId::ClaudeCode),
        "Codex" => client == ClientId::Codex,
        "VS Code" => client == ClientId::VsCode,
        "Cursor" => client == ClientId::Cursor,
        "Windsurf" => client == ClientId::Windsurf,
        _ => true,
    }
}

fn match_configured_server<'a>(
    proc: &RawProcess,
    fp: &str,
    real_host: &str,
    configured: &'a [ConfiguredServer],
) -> Option<&'a ConfiguredServer> {
    let filter_by_host = |c: &&ConfiguredServer| {
        real_host == "Unknown" || real_host_matches_client(real_host, c.client)
    };

    // 1. Exact fingerprint match wins unconditionally (scoped to real_host if known).
    if let Some(exact) = configured
        .iter()
        .filter(filter_by_host)
        .find(|c| c.expected_fingerprint.as_deref() == Some(fp))
    {
        return Some(exact);
    }

    // 2. Command + args match, scoped to real_host when known so OpenCode NEVER steals Antigravity's config.
    let proc_exe_base = file_name_lower(&proc.exe_path);
    let mut best: Option<(i32, &'a ConfiguredServer)> = None;
    for cfg in configured.iter().filter(filter_by_host) {
        let Some(cmd) = cfg.command.as_deref() else {
            continue;
        };
        let cmd_base = file_name_lower(cmd);
        let cmd_matches =
            !cmd_base.is_empty() && (proc.exe_path == cmd || proc_exe_base == cmd_base);
        if !cmd_matches {
            continue;
        }
        let args_match = cfg
            .args
            .iter()
            .all(|ca| proc.args.iter().any(|pa| pa == ca || pa.ends_with(ca)));
        if !args_match {
            continue;
        }

        let mut score = 10 + (cfg.args.len() as i32);
        let name_lower = cfg.server_name.to_ascii_lowercase();
        if proc
            .args
            .iter()
            .any(|a| a.to_ascii_lowercase().contains(&name_lower))
        {
            score += 5;
        }
        if best.is_none_or(|(bs, _)| score > bs) {
            best = Some((score, cfg));
        }
    }

    best.map(|(_, cfg)| cfg)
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

fn infer_transport(proc: &RawProcess, cfg: Option<&ConfiguredServer>) -> McpTransport {
    if let Some(c) = cfg {
        if c.url.is_some() {
            return McpTransport::HttpOrSse;
        }
    }
    let joined = proc.args.join(" ").to_ascii_lowercase();
    if joined.contains("--sse") || joined.contains("--http") || joined.contains("--port") {
        McpTransport::HttpOrSse
    } else {
        McpTransport::Stdio
    }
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

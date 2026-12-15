pub mod client;
pub mod launchd;
pub mod proxy_stub;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{ArgAction, CommandFactory, Parser, Subcommand};
use mcp_pulse_core::macos::code_sign::build_info_json;
use mcp_pulse_core::paths::AppPaths;
use mcp_pulse_ipc::errors::ErrorCode;
use mcp_pulse_ipc::protocol::{
    Command, KillJobAccepted, KillJobResult, KillJobState, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR,
};
use uuid::Uuid;

use client::{resolve_home, CliClientError, DaemonSession};

#[derive(Debug, Parser)]
#[command(
    name = "mcp-pulse",
    version,
    about = "Ultra-low-token socket-only CLI for mcp-pulsed"
)]
pub struct Cli {
    /// Print build metadata (version, git sha, build mode, signing identity) and exit
    #[arg(long)]
    pub build_info: bool,

    #[command(subcommand)]
    pub command: Option<TopCommand>,
}

#[derive(Debug, Subcommand)]
pub enum TopCommand {
    /// Show system memory, MCP count, duplicates, and orphans
    Status {
        #[arg(long)]
        compact: bool,
        #[arg(long)]
        json: bool,
    },
    /// List running MCP servers
    List {
        #[arg(long)]
        compact: bool,
        #[arg(long, value_delimiter = ',')]
        fields: Option<Vec<String>>,
        #[arg(long)]
        since_seq: Option<u64>,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// List grouped user applications and AI hosts
    Apps {
        #[arg(long)]
        compact: bool,
        #[arg(long)]
        include_system: bool,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Fetch full daemon snapshot JSON (servers, apps, review queue, auto-wrap, path)
    Snapshot,
    /// Stop an MCP process tree safely via daemon policy
    Kill {
        pid: u32,
        #[arg(long)]
        start: u64,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        wait: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Plan or execute cleanup of eligible orphan/idle MCPs
    Clean {
        #[arg(long)]
        orphans: bool,
        #[arg(long)]
        idle: bool,
        /// Plan-only dry-run (computes deterministic plan_hash without terminating processes)
        #[arg(long, visible_alias = "dry-run")]
        plan: bool,
        /// Execute cleanup against a verified --plan-hash
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        plan_hash: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Inspect or toggle 9-client MCP configurations via WAL
    Mcp {
        #[command(subcommand)]
        action: McpSubcommand,
    },
    /// List or apply MCP profiles
    Profile {
        #[command(subcommand)]
        action: ProfileSubcommand,
    },
    /// Update daemon policy settings (auto-reap, opencode sleep, lazy proxy, auto-wrap)
    Config {
        #[command(subcommand)]
        action: ConfigSubcommand,
    },
    /// Review and resolve quarantined Auto-Wrap review queue items
    Review {
        #[command(subcommand)]
        action: ReviewSubcommand,
    },
    /// Read redacted audit log entries or undo a reversible config mutation
    Audit {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[command(subcommand)]
        action: Option<AuditSubcommand>,
    },
    /// Manage mcp-pulsed LaunchAgent lifecycle, PATH snapshot, and quarantine state
    Daemon {
        #[command(subcommand)]
        action: DaemonSubcommand,
    },
    /// Lazy proxy stdio shim or proxy pool management
    Proxy {
        #[arg(long)]
        server_id: Option<String>,
        #[arg(long)]
        client: Option<String>,
        #[command(subcommand)]
        action: Option<ProxySubcommand>,
    },
    /// Unwrap wrapped MCP servers back to direct upstream launch
    Unwrap {
        #[arg(long)]
        all: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum McpSubcommand {
    List,
    Enable {
        client: String,
        server: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Disable {
        client: String,
        server: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    DismissRestart {
        client: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProfileSubcommand {
    List,
    Apply {
        name: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Save {
        name: String,
        #[arg(long, default_value = "")]
        description: String,
        #[arg(long)]
        overwrite: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Delete {
        name: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConfigSubcommand {
    /// Update unmanaged orphan/idle reaper policy
    AutoReap {
        #[arg(long, action = ArgAction::Set)]
        auto_clean_orphans: bool,
        #[arg(long, action = ArgAction::Set)]
        auto_idle_enabled: bool,
        #[arg(long)]
        idle_minutes: u32,
        #[arg(long, value_delimiter = ',')]
        protected_apps: Vec<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Update OpenCode session auto-sleep policy
    OpencodeSleep {
        #[arg(long, action = ArgAction::Set)]
        enabled: bool,
        #[arg(long)]
        idle_minutes: u32,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Update lazy proxy idle threshold or activate Kill-Switch v2
    LazyProxy {
        #[arg(long)]
        idle_minutes: u32,
        #[arg(long)]
        kill_switch: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Configure per-client Auto-Wrap policy, circuit-breaker reset, or opt-out clearing
    AutoWrap {
        #[arg(long)]
        client: String,
        #[arg(long, action = ArgAction::Set)]
        enabled: bool,
        #[arg(long)]
        reset_circuit_breaker: bool,
        #[arg(long)]
        clear_opt_out: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Pause Auto-Wrap globally or for one client for 24h (or resume early)
    #[command(name = "auto-wrap-pause-24h")]
    AutoWrapPause24h {
        #[arg(long)]
        client: Option<String>,
        #[arg(long)]
        resume: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ReviewSubcommand {
    /// List pending Auto-Wrap review queue items from daemon snapshot
    List,
    /// Approve a reviewed item using its CAS config HMAC (wraps into LAZY_ONLY_NO_SHARE)
    Approve {
        instance_key: String,
        #[arg(long)]
        expected_hmac: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Reject a reviewed item using its CAS config HMAC (records permanent opt-out)
    Reject {
        instance_key: String,
        #[arg(long)]
        expected_hmac: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuditSubcommand {
    /// List redacted audit entries
    List {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Undo a reversible config mutation transaction from the audit log with CAS guard
    Undo {
        tx_id: String,
        #[arg(long)]
        expected_sha256: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum DaemonSubcommand {
    Install,
    Uninstall,
    Start,
    Stop,
    Status,
    /// Negotiate v2.3 protocol handshake and inspect daemon capabilities/build info
    Handshake,
    /// Re-probe deterministic/shell PATH snapshot and sync broker + LaunchAgent plist
    RefreshPath {
        #[arg(long)]
        probe_shell: bool,
        #[arg(long, value_delimiter = ',')]
        confirm_entries: Option<Vec<String>>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Reconcile a v4->v5 legacy_completed idempotency key in daemon SQLite cache
    ReconcileIdempotency {
        key: String,
        #[arg(long)]
        expected_state_hash: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Inspect or resolve daemon startup quarantine (`daemon-startup-error.json`) offline
    ResolveQuarantine {
        #[arg(long)]
        confirm: bool,
    },
    /// Query status of an asynchronous kill job
    JobStatus {
        job_id: Uuid,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProxySubcommand {
    Wrap {
        client: String,
        server: String,
        #[arg(long)]
        share_mode: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Unwrap {
        client: String,
        server: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        cascade_links: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    WrapAll {
        #[arg(long)]
        dry_run: bool,
        /// Filter by client slug (e.g. `claude-desktop,cursor`) or `client:server` pairs
        #[arg(long, value_delimiter = ',')]
        targets: Option<Vec<String>>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Sync {
        source_client: String,
        source_server: String,
        #[arg(long = "to", value_delimiter = ',', required = true)]
        to: Vec<String>,
        #[arg(long, default_value = "skip")]
        conflict: String,
        #[arg(long)]
        allow_stateful: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Unsync {
        source_server_id: String,
        target_client: String,
        target_server_name: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    BreakLock {
        server_id: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    List,
    Status,
    Wake {
        server_id: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Sleep {
        server_id: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Refresh {
        server_id: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Re-hash a wrapped binary/interpreter after upstream tool upgrade (`client server` or `server_id`)
    ReResolve {
        target: String,
        server_name: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Override per-server auto-sleep eligibility (`client server` or `server_id`)
    AutoSleep {
        target: String,
        server_name: Option<String>,
        #[arg(long, action = ArgAction::Set)]
        eligible: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
}

pub fn parse_wrap_all_targets(raw: Option<Vec<String>>) -> Option<Vec<(String, String)>> {
    raw.and_then(|items| {
        let parsed: Vec<(String, String)> = items
            .into_iter()
            .filter_map(|item| {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    return None;
                }
                if let Some((client, server)) = trimmed.split_once(':') {
                    let s = if server.trim().is_empty() {
                        "*".to_string()
                    } else {
                        server.trim().to_string()
                    };
                    Some((client.trim().to_string(), s))
                } else {
                    Some((trimmed.to_string(), "*".to_string()))
                }
            })
            .collect();
        (!parsed.is_empty()).then_some(parsed)
    })
}

/// Converts a parsed `TopCommand` into its primary IPC `Command` (when statically determinable
/// without daemon lookup) for contract testing. Returns `None` for local-only commands such as
/// `daemon install|start|stop|status|resolve-quarantine`, `unwrap --all=false`, or bare `proxy`.
pub fn command_preview_for_contract(cmd: &TopCommand) -> Option<Command> {
    match cmd {
        TopCommand::Status { compact, .. } => Some(Command::Status { compact: *compact }),
        TopCommand::List {
            compact,
            fields,
            since_seq,
            limit,
        } => Some(Command::ListMcps {
            compact: *compact,
            fields: fields.clone(),
            since_seq: *since_seq,
            limit: limit.or_else(|| compact.then_some(10)),
        }),
        TopCommand::Apps {
            compact,
            include_system,
            limit,
        } => Some(Command::ListApps {
            compact: *compact,
            include_system: *include_system,
            limit: limit.or_else(|| compact.then_some(10)),
        }),
        TopCommand::Snapshot => Some(Command::GetSnapshot),
        TopCommand::Kill {
            pid,
            start,
            force,
            dry_run,
            ..
        } => Some(Command::KillProcess {
            pid: *pid,
            start_abstime: *start,
            force: *force,
            dry_run: *dry_run,
            confirm_nonce: None,
        }),
        TopCommand::Clean {
            orphans,
            idle,
            plan: _,
            apply,
            plan_hash,
            ..
        } => {
            let eff_orphans = if !*orphans && !*idle { true } else { *orphans };
            Some(Command::Clean {
                orphans: eff_orphans,
                idle: *idle,
                dry_run: !*apply,
                apply: *apply,
                plan_hash: plan_hash.clone(),
            })
        }
        TopCommand::Mcp { action } => match action {
            McpSubcommand::List => Some(Command::ListMcps {
                compact: false,
                fields: None,
                since_seq: None,
                limit: None,
            }),
            McpSubcommand::Enable {
                client,
                server,
                dry_run,
                ..
            } => Some(Command::SetMcp {
                client: client.clone(),
                server: server.clone(),
                enabled: true,
                dry_run: *dry_run,
            }),
            McpSubcommand::Disable {
                client,
                server,
                dry_run,
                ..
            } => Some(Command::SetMcp {
                client: client.clone(),
                server: server.clone(),
                enabled: false,
                dry_run: *dry_run,
            }),
            McpSubcommand::DismissRestart { client, .. } => Some(Command::DismissRestartBanner {
                client: client.clone(),
            }),
        },
        TopCommand::Profile { action } => match action {
            ProfileSubcommand::List => Some(Command::ListProfiles),
            ProfileSubcommand::Apply { name, dry_run, .. } => Some(Command::ApplyProfile {
                name: name.clone(),
                dry_run: *dry_run,
            }),
            ProfileSubcommand::Save {
                name,
                description,
                overwrite,
                ..
            } => Some(Command::SaveCurrentProfile {
                name: name.clone(),
                description: description.clone(),
                overwrite: *overwrite,
            }),
            ProfileSubcommand::Delete { name, .. } => {
                Some(Command::DeleteProfile { name: name.clone() })
            }
        },
        TopCommand::Config { action } => match action {
            ConfigSubcommand::AutoReap {
                auto_clean_orphans,
                auto_idle_enabled,
                idle_minutes,
                protected_apps,
                ..
            } => Some(Command::UpdateAutoReap {
                auto_clean_orphans: *auto_clean_orphans,
                auto_idle_enabled: *auto_idle_enabled,
                idle_minutes: *idle_minutes,
                protected_apps: protected_apps.clone(),
            }),
            ConfigSubcommand::OpencodeSleep {
                enabled,
                idle_minutes,
                dry_run,
                ..
            } => Some(Command::UpdateOpenCodeAutoSleep {
                enabled: *enabled,
                dry_run: *dry_run,
                idle_minutes: *idle_minutes,
            }),
            ConfigSubcommand::LazyProxy {
                idle_minutes,
                kill_switch,
                ..
            } => Some(Command::UpdateLazyProxyConfig {
                idle_minutes: *idle_minutes,
                kill_switch: *kill_switch,
            }),
            ConfigSubcommand::AutoWrap {
                client,
                enabled,
                reset_circuit_breaker,
                clear_opt_out,
                idempotency_key,
            } => Some(Command::UpdateAutoWrapPolicy {
                client: client.clone(),
                enabled: *enabled,
                reset_circuit_breaker: *reset_circuit_breaker,
                clear_opt_out_instance_key: clear_opt_out.clone(),
                idempotency_key: idempotency_key.clone(),
            }),
            ConfigSubcommand::AutoWrapPause24h {
                client,
                resume,
                idempotency_key,
            } => Some(Command::PauseAutoWrap24h {
                client: client.clone(),
                resume: *resume,
                idempotency_key: idempotency_key.clone(),
            }),
        },
        TopCommand::Review { action } => match action {
            ReviewSubcommand::List => Some(Command::GetSnapshot),
            ReviewSubcommand::Approve {
                instance_key,
                expected_hmac,
                idempotency_key,
            } => Some(Command::ResolveReviewItem {
                instance_key: instance_key.clone(),
                approve: true,
                expected_config_hmac: expected_hmac.clone(),
                idempotency_key: idempotency_key.clone(),
            }),
            ReviewSubcommand::Reject {
                instance_key,
                expected_hmac,
                idempotency_key,
            } => Some(Command::ResolveReviewItem {
                instance_key: instance_key.clone(),
                approve: false,
                expected_config_hmac: expected_hmac.clone(),
                idempotency_key: idempotency_key.clone(),
            }),
        },
        TopCommand::Audit { limit, action } => match action {
            None => Some(Command::GetAudit { limit: *limit }),
            Some(AuditSubcommand::List { limit: l }) => Some(Command::GetAudit { limit: *l }),
            Some(AuditSubcommand::Undo {
                tx_id,
                expected_sha256,
                dry_run,
                ..
            }) => Some(Command::UndoAuditEntry {
                tx_id: tx_id.clone(),
                expected_sha256: expected_sha256.clone(),
                dry_run: *dry_run,
            }),
        },
        TopCommand::Daemon { action } => match action {
            DaemonSubcommand::Handshake => Some(Command::Handshake {
                client_major: IPC_PROTOCOL_MAJOR,
                client_minor: IPC_PROTOCOL_MINOR,
                client_version: env!("CARGO_PKG_VERSION").to_string(),
            }),
            DaemonSubcommand::RefreshPath {
                probe_shell,
                confirm_entries,
                idempotency_key,
            } => Some(Command::RefreshPathSnapshot {
                probe_shell: *probe_shell,
                confirm_entries: confirm_entries.clone(),
                idempotency_key: idempotency_key.clone(),
            }),
            DaemonSubcommand::ReconcileIdempotency {
                key,
                expected_state_hash,
                ..
            } => Some(Command::ReconcileLegacyIdempotency {
                key: key.clone(),
                expected_state_hash: expected_state_hash.clone(),
            }),
            DaemonSubcommand::JobStatus { job_id } => Some(Command::JobStatus { job_id: *job_id }),
            DaemonSubcommand::Install
            | DaemonSubcommand::Uninstall
            | DaemonSubcommand::Start
            | DaemonSubcommand::Stop
            | DaemonSubcommand::Status
            | DaemonSubcommand::ResolveQuarantine { .. } => None,
        },
        TopCommand::Proxy {
            action: Some(sub), ..
        } => match sub {
            ProxySubcommand::Wrap {
                client,
                server,
                share_mode,
                dry_run,
                ..
            } => Some(Command::WrapMcp {
                client: client.clone(),
                server: server.clone(),
                share_mode: share_mode.clone(),
                dry_run: *dry_run,
            }),
            ProxySubcommand::Unwrap {
                client,
                server,
                dry_run,
                cascade_links,
                ..
            } => Some(Command::UnwrapMcp {
                client: client.clone(),
                server: server.clone(),
                dry_run: *dry_run,
                cascade_links: *cascade_links,
            }),
            ProxySubcommand::WrapAll {
                dry_run, targets, ..
            } => Some(Command::WrapAllSafe {
                dry_run: *dry_run,
                targets: parse_wrap_all_targets(targets.clone()),
            }),
            ProxySubcommand::Sync {
                source_client,
                source_server,
                to,
                conflict,
                allow_stateful,
                dry_run,
                ..
            } => Some(Command::SyncServerToClients {
                source_client: source_client.clone(),
                source_server: source_server.clone(),
                target_clients: to.clone(),
                conflict_policy: conflict.clone(),
                allow_stateful_sync: *allow_stateful,
                dry_run: *dry_run,
            }),
            ProxySubcommand::Unsync {
                source_server_id,
                target_client,
                target_server_name,
                dry_run,
                ..
            } => Some(Command::UnsyncServer {
                source_server_id: source_server_id.clone(),
                target_client: target_client.clone(),
                target_server_name: target_server_name.clone(),
                dry_run: *dry_run,
            }),
            ProxySubcommand::BreakLock { server_id, .. } => Some(Command::BreakServerLock {
                server_id: server_id.clone(),
            }),
            ProxySubcommand::List | ProxySubcommand::Status => Some(Command::ProxyList),
            ProxySubcommand::Wake { server_id, .. } => Some(Command::ProxyWake {
                server_id: server_id.clone(),
            }),
            ProxySubcommand::Sleep { server_id, .. } => Some(Command::ProxySleep {
                server_id: server_id.clone(),
            }),
            ProxySubcommand::Refresh { server_id, .. } => Some(Command::ProxyRefresh {
                server_id: server_id.clone(),
            }),
            ProxySubcommand::ReResolve {
                target,
                server_name,
                idempotency_key,
            } => {
                let (c, s) = split_client_server_guess(target, server_name.as_deref());
                Some(Command::ReResolveWrappedBinary {
                    client: c,
                    server_name: s,
                    idempotency_key: idempotency_key.clone(),
                })
            }
            ProxySubcommand::AutoSleep {
                target,
                server_name,
                eligible,
                idempotency_key,
            } => {
                let (c, s) = split_client_server_guess(target, server_name.as_deref());
                Some(Command::SetServerAutoSleepEligible {
                    client: c,
                    server_name: s,
                    eligible: *eligible,
                    idempotency_key: idempotency_key.clone(),
                })
            }
        },
        TopCommand::Proxy { action: None, .. } => None,
        TopCommand::Unwrap { all, dry_run, .. } => {
            all.then_some(Command::UnwrapAll { dry_run: *dry_run })
        }
    }
}

fn split_client_server_guess(target: &str, server_name: Option<&str>) -> (String, String) {
    if let Some(s) = server_name {
        return (target.to_string(), s.to_string());
    }
    if let Some((c, s)) = target.split_once(':') {
        return (c.to_string(), s.to_string());
    }
    if let Some((c, s)) = target.split_once("__") {
        return (c.to_string(), s.to_string());
    }
    (target.to_string(), String::new())
}

pub fn run_cli_entrypoint() -> i32 {
    let cli = Cli::parse();
    if cli.build_info {
        println!("{}", build_info_json("cli"));
        return 0;
    }

    let Some(command) = cli.command else {
        let mut cmd = Cli::command();
        let _ = cmd.print_help();
        eprintln!();
        return 2;
    };

    let home = match resolve_home() {
        Ok(h) => h,
        Err(err) => {
            println!("{}", err.to_json_value());
            return 1;
        }
    };

    // Zero-Tokio fast path: stdio proxy stub NEVER starts a Tokio runtime.
    if let TopCommand::Proxy {
        action: None,
        server_id,
        client,
    } = &command
    {
        let (Some(sid), Some(host)) = (server_id.as_deref(), client.as_deref()) else {
            eprintln!(
                "mcp-pulse proxy requires `--server-id <id> --client <host>` or a proxy subcommand"
            );
            return 2;
        };
        return proxy_stub::run_proxy_stub(&home, sid, host);
    }

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            println!(
                "{}",
                serde_json::json!({
                    "error": "ERR_INTERNAL",
                    "code": "ERR_INTERNAL",
                    "message": format!("failed to start runtime: {e}"),
                })
            );
            return 1;
        }
    };
    rt.block_on(async_main(home, command))
}

async fn async_main(home: std::path::PathBuf, command: TopCommand) -> i32 {
    if let TopCommand::Daemon {
        action:
            act @ (DaemonSubcommand::Install
            | DaemonSubcommand::Uninstall
            | DaemonSubcommand::Start
            | DaemonSubcommand::Stop
            | DaemonSubcommand::Status
            | DaemonSubcommand::ResolveQuarantine { .. }),
    } = &command
    {
        let res = match act {
            DaemonSubcommand::Install => launchd::install(&home),
            DaemonSubcommand::Uninstall => launchd::uninstall(&home),
            DaemonSubcommand::Start => launchd::start(),
            DaemonSubcommand::Stop => launchd::stop(),
            DaemonSubcommand::Status => Ok(launchd::status(&home)),
            DaemonSubcommand::ResolveQuarantine { confirm } => {
                resolve_quarantine_offline(&home, *confirm)
            }
            _ => unreachable!(),
        };
        match res {
            Ok(v) => {
                println!("{v}");
                return 0;
            }
            Err(msg) => {
                println!(
                    "{}",
                    serde_json::json!({
                        "error": "ERR_INTERNAL",
                        "code": "ERR_INTERNAL",
                        "message": msg,
                    })
                );
                return 1;
            }
        }
    }

    let mut session = match DaemonSession::connect_or_kickstart(&home).await {
        Ok(s) => s,
        Err(err) => {
            println!("{}", err.to_json_value());
            return 1;
        }
    };

    match dispatch(&home, &mut session, command).await {
        Ok(val) => {
            println!("{val}");
            0
        }
        Err(err) => {
            println!("{}", err.to_json_value());
            if matches!(
                &err,
                CliClientError::Api(api)
                    if matches!(
                        api.code,
                        ErrorCode::ErrIdempotencyReconcileRequired
                            | ErrorCode::ErrTxReconcileRequired
                    )
            ) {
                4
            } else {
                1
            }
        }
    }
}

async fn resolve_wrapped_target(
    session: &mut DaemonSession,
    target: &str,
    server_name: Option<String>,
) -> Result<(String, String), CliClientError> {
    if let Some(s) = server_name {
        return Ok((target.to_string(), s));
    }
    if let Some((c, s)) = target.split_once(':') {
        return Ok((c.to_string(), s.to_string()));
    }
    if let Ok(snap) = session.send(Command::GetSnapshot, None).await {
        if let Some(servers) = snap.get("servers").and_then(|v| v.as_array()) {
            for entry in servers {
                if entry.get("server_id").and_then(|v| v.as_str()) == Some(target) {
                    if let (Some(c), Some(n)) = (
                        entry.get("client").and_then(|v| v.as_str()),
                        entry.get("name").and_then(|v| v.as_str()),
                    ) {
                        return Ok((c.to_string(), n.to_string()));
                    }
                }
            }
        }
    }
    if let Some((c, s)) = target.split_once("__") {
        return Ok((c.to_string(), s.to_string()));
    }
    Err(CliClientError::Transport(format!(
        "could not resolve client & server_name from target '{target}'; pass `<client> <server_name>`"
    )))
}

async fn dispatch(
    home: &Path,
    session: &mut DaemonSession,
    cmd: TopCommand,
) -> Result<serde_json::Value, CliClientError> {
    match cmd {
        TopCommand::Status { compact, json: _ } => {
            session.send(Command::Status { compact }, None).await
        }
        TopCommand::List {
            compact,
            fields,
            since_seq,
            limit,
        } => {
            let eff_limit = limit.or_else(|| compact.then_some(10));
            session
                .send(
                    Command::ListMcps {
                        compact,
                        fields,
                        since_seq,
                        limit: eff_limit,
                    },
                    None,
                )
                .await
        }
        TopCommand::Apps {
            compact,
            include_system,
            limit,
        } => {
            let eff_limit = limit.or_else(|| compact.then_some(10));
            session
                .send(
                    Command::ListApps {
                        compact,
                        include_system,
                        limit: eff_limit,
                    },
                    None,
                )
                .await
        }
        TopCommand::Snapshot => session.send(Command::GetSnapshot, None).await,
        TopCommand::Kill {
            pid,
            start,
            force,
            dry_run,
            wait,
            idempotency_key,
        } => {
            let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
            let val = session
                .send(
                    Command::KillProcess {
                        pid,
                        start_abstime: start,
                        force,
                        dry_run,
                        confirm_nonce: None,
                    },
                    key,
                )
                .await?;

            if !wait || dry_run {
                return Ok(val);
            }

            let accepted: KillJobAccepted = serde_json::from_value(val.clone())
                .map_err(|e| CliClientError::Transport(e.to_string()))?;

            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let job_val = session
                    .send(
                        Command::JobStatus {
                            job_id: accepted.job_id,
                        },
                        None,
                    )
                    .await?;
                let job: KillJobResult = serde_json::from_value(job_val.clone())
                    .map_err(|e| CliClientError::Transport(e.to_string()))?;
                if matches!(
                    job.state,
                    KillJobState::Completed | KillJobState::Failed | KillJobState::DryRun
                ) {
                    return Ok(job_val);
                }
                if Instant::now() >= deadline {
                    return Ok(job_val);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        TopCommand::Clean {
            orphans,
            idle,
            plan,
            apply,
            plan_hash,
            idempotency_key,
        } => {
            if plan && apply {
                return Err(CliClientError::Transport(
                    "cannot pass both --plan/--dry-run and --apply".into(),
                ));
            }
            if !plan && !apply {
                eprintln!(
                    "notice: bare `mcp-pulse clean` defaults to dry-run (`--plan`); pass `--plan` to silence or `--apply --plan-hash <HASH>` to execute."
                );
            }
            let eff_orphans = if !orphans && !idle { true } else { orphans };
            let dry_run = !apply;
            let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
            session
                .send(
                    Command::Clean {
                        orphans: eff_orphans,
                        idle,
                        dry_run,
                        apply,
                        plan_hash,
                    },
                    key,
                )
                .await
        }
        TopCommand::Mcp { action } => match action {
            McpSubcommand::List => {
                session
                    .send(
                        Command::ListMcps {
                            compact: false,
                            fields: None,
                            since_seq: None,
                            limit: None,
                        },
                        None,
                    )
                    .await
            }
            McpSubcommand::Enable {
                client,
                server,
                dry_run,
                idempotency_key,
            } => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::SetMcp {
                            client,
                            server,
                            enabled: true,
                            dry_run,
                        },
                        key,
                    )
                    .await
            }
            McpSubcommand::Disable {
                client,
                server,
                dry_run,
                idempotency_key,
            } => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::SetMcp {
                            client,
                            server,
                            enabled: false,
                            dry_run,
                        },
                        key,
                    )
                    .await
            }
            McpSubcommand::DismissRestart {
                client,
                idempotency_key,
            } => {
                let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(Command::DismissRestartBanner { client }, key)
                    .await
            }
        },
        TopCommand::Profile { action } => match action {
            ProfileSubcommand::List => session.send(Command::ListProfiles, None).await,
            ProfileSubcommand::Apply {
                name,
                dry_run,
                idempotency_key,
            } => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(Command::ApplyProfile { name, dry_run }, key)
                    .await
            }
            ProfileSubcommand::Save {
                name,
                description,
                overwrite,
                idempotency_key,
            } => {
                let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::SaveCurrentProfile {
                            name,
                            description,
                            overwrite,
                        },
                        key,
                    )
                    .await
            }
            ProfileSubcommand::Delete {
                name,
                idempotency_key,
            } => {
                let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
                session.send(Command::DeleteProfile { name }, key).await
            }
        },
        TopCommand::Config { action } => match action {
            ConfigSubcommand::AutoReap {
                auto_clean_orphans,
                auto_idle_enabled,
                idle_minutes,
                protected_apps,
                idempotency_key,
            } => {
                let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::UpdateAutoReap {
                            auto_clean_orphans,
                            auto_idle_enabled,
                            idle_minutes,
                            protected_apps,
                        },
                        key,
                    )
                    .await
            }
            ConfigSubcommand::OpencodeSleep {
                enabled,
                idle_minutes,
                dry_run,
                idempotency_key,
            } => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::UpdateOpenCodeAutoSleep {
                            enabled,
                            dry_run,
                            idle_minutes,
                        },
                        key,
                    )
                    .await
            }
            ConfigSubcommand::LazyProxy {
                idle_minutes,
                kill_switch,
                idempotency_key,
            } => {
                let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::UpdateLazyProxyConfig {
                            idle_minutes,
                            kill_switch,
                        },
                        key,
                    )
                    .await
            }
            ConfigSubcommand::AutoWrap {
                client,
                enabled,
                reset_circuit_breaker,
                clear_opt_out,
                idempotency_key,
            } => {
                let key = idempotency_key.unwrap_or_else(new_idem_key);
                session
                    .send(
                        Command::UpdateAutoWrapPolicy {
                            client,
                            enabled,
                            reset_circuit_breaker,
                            clear_opt_out_instance_key: clear_opt_out,
                            idempotency_key: Some(key.clone()),
                        },
                        Some(key),
                    )
                    .await
            }
            ConfigSubcommand::AutoWrapPause24h {
                client,
                resume,
                idempotency_key,
            } => {
                let key = idempotency_key.unwrap_or_else(new_idem_key);
                session
                    .send(
                        Command::PauseAutoWrap24h {
                            client,
                            resume,
                            idempotency_key: Some(key.clone()),
                        },
                        Some(key),
                    )
                    .await
            }
        },
        TopCommand::Review { action } => match action {
            ReviewSubcommand::List => {
                let snap = session.send(Command::GetSnapshot, None).await?;
                let items = snap
                    .get("review_queue")
                    .cloned()
                    .unwrap_or_else(|| serde_json::json!([]));
                Ok(serde_json::json!({ "review_queue": items }))
            }
            ReviewSubcommand::Approve {
                instance_key,
                expected_hmac,
                idempotency_key,
            } => {
                let key = idempotency_key.unwrap_or_else(new_idem_key);
                session
                    .send(
                        Command::ResolveReviewItem {
                            instance_key,
                            approve: true,
                            expected_config_hmac: expected_hmac,
                            idempotency_key: Some(key.clone()),
                        },
                        Some(key),
                    )
                    .await
            }
            ReviewSubcommand::Reject {
                instance_key,
                expected_hmac,
                idempotency_key,
            } => {
                let key = idempotency_key.unwrap_or_else(new_idem_key);
                session
                    .send(
                        Command::ResolveReviewItem {
                            instance_key,
                            approve: false,
                            expected_config_hmac: expected_hmac,
                            idempotency_key: Some(key.clone()),
                        },
                        Some(key),
                    )
                    .await
            }
        },
        TopCommand::Audit { limit, action } => match action {
            None => session.send(Command::GetAudit { limit }, None).await,
            Some(AuditSubcommand::List { limit: l }) => {
                session.send(Command::GetAudit { limit: l }, None).await
            }
            Some(AuditSubcommand::Undo {
                tx_id,
                expected_sha256,
                dry_run,
                idempotency_key,
            }) => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::UndoAuditEntry {
                            tx_id,
                            expected_sha256,
                            dry_run,
                        },
                        key,
                    )
                    .await
            }
        },
        TopCommand::Daemon { action } => match action {
            DaemonSubcommand::Handshake => {
                session
                    .send(
                        Command::Handshake {
                            client_major: IPC_PROTOCOL_MAJOR,
                            client_minor: IPC_PROTOCOL_MINOR,
                            client_version: env!("CARGO_PKG_VERSION").to_string(),
                        },
                        None,
                    )
                    .await
            }
            DaemonSubcommand::RefreshPath {
                probe_shell,
                confirm_entries,
                idempotency_key,
            } => {
                let key = idempotency_key.unwrap_or_else(new_idem_key);
                let mut val = session
                    .send(
                        Command::RefreshPathSnapshot {
                            probe_shell,
                            confirm_entries,
                            idempotency_key: Some(key.clone()),
                        },
                        Some(key),
                    )
                    .await?;
                if let Some(entries) = val.get("entries").and_then(|v| v.as_array()) {
                    let joined: Vec<&str> = entries.iter().filter_map(|e| e.as_str()).collect();
                    if !joined.is_empty() {
                        let path_env = joined.join(":");
                        let updated =
                            launchd::refresh_plist_if_installed(home, &path_env).unwrap_or(false);
                        if let Some(obj) = val.as_object_mut() {
                            obj.insert(
                                "launchd_plist_updated".to_string(),
                                serde_json::Value::Bool(updated),
                            );
                        }
                    }
                }
                Ok(val)
            }
            DaemonSubcommand::ReconcileIdempotency {
                key,
                expected_state_hash,
                idempotency_key,
            } => {
                let req_key = idempotency_key.unwrap_or_else(new_idem_key);
                session
                    .send(
                        Command::ReconcileLegacyIdempotency {
                            key,
                            expected_state_hash,
                        },
                        Some(req_key),
                    )
                    .await
            }
            DaemonSubcommand::JobStatus { job_id } => {
                session.send(Command::JobStatus { job_id }, None).await
            }
            DaemonSubcommand::Install
            | DaemonSubcommand::Uninstall
            | DaemonSubcommand::Start
            | DaemonSubcommand::Stop
            | DaemonSubcommand::Status
            | DaemonSubcommand::ResolveQuarantine { .. } => {
                unreachable!("handled offline prior to daemon connect")
            }
        },
        TopCommand::Proxy {
            action: Some(sub), ..
        } => match sub {
            ProxySubcommand::Wrap {
                client,
                server,
                share_mode,
                dry_run,
                idempotency_key,
            } => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::WrapMcp {
                            client,
                            server,
                            share_mode,
                            dry_run,
                        },
                        key,
                    )
                    .await
            }
            ProxySubcommand::Unwrap {
                client,
                server,
                dry_run,
                cascade_links,
                idempotency_key,
            } => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::UnwrapMcp {
                            client,
                            server,
                            dry_run,
                            cascade_links,
                        },
                        key,
                    )
                    .await
            }
            ProxySubcommand::WrapAll {
                dry_run,
                targets,
                idempotency_key,
            } => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::WrapAllSafe {
                            dry_run,
                            targets: parse_wrap_all_targets(targets),
                        },
                        key,
                    )
                    .await
            }
            ProxySubcommand::Sync {
                source_client,
                source_server,
                to,
                conflict,
                allow_stateful,
                dry_run,
                idempotency_key,
            } => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::SyncServerToClients {
                            source_client,
                            source_server,
                            target_clients: to,
                            conflict_policy: conflict,
                            allow_stateful_sync: allow_stateful,
                            dry_run,
                        },
                        key,
                    )
                    .await
            }
            ProxySubcommand::Unsync {
                source_server_id,
                target_client,
                target_server_name,
                dry_run,
                idempotency_key,
            } => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::UnsyncServer {
                            source_server_id,
                            target_client,
                            target_server_name,
                            dry_run,
                        },
                        key,
                    )
                    .await
            }
            ProxySubcommand::BreakLock {
                server_id,
                idempotency_key,
            } => {
                let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(Command::BreakServerLock { server_id }, key)
                    .await
            }
            ProxySubcommand::List | ProxySubcommand::Status => {
                session.send(Command::ProxyList, None).await
            }
            ProxySubcommand::Wake {
                server_id,
                idempotency_key,
            } => {
                let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
                session.send(Command::ProxyWake { server_id }, key).await
            }
            ProxySubcommand::Sleep {
                server_id,
                idempotency_key,
            } => {
                let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
                session.send(Command::ProxySleep { server_id }, key).await
            }
            ProxySubcommand::Refresh {
                server_id,
                idempotency_key,
            } => {
                let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
                session.send(Command::ProxyRefresh { server_id }, key).await
            }
            ProxySubcommand::ReResolve {
                target,
                server_name,
                idempotency_key,
            } => {
                let (client, server_name) =
                    resolve_wrapped_target(session, &target, server_name).await?;
                let key = idempotency_key.unwrap_or_else(new_idem_key);
                session
                    .send(
                        Command::ReResolveWrappedBinary {
                            client,
                            server_name,
                            idempotency_key: Some(key.clone()),
                        },
                        Some(key),
                    )
                    .await
            }
            ProxySubcommand::AutoSleep {
                target,
                server_name,
                eligible,
                idempotency_key,
            } => {
                let (client, server_name) =
                    resolve_wrapped_target(session, &target, server_name).await?;
                let key = idempotency_key.unwrap_or_else(new_idem_key);
                session
                    .send(
                        Command::SetServerAutoSleepEligible {
                            client,
                            server_name,
                            eligible,
                            idempotency_key: Some(key.clone()),
                        },
                        Some(key),
                    )
                    .await
            }
        },
        TopCommand::Proxy { action: None, .. } => {
            unreachable!("handled prior to daemon connect")
        }
        TopCommand::Unwrap {
            all,
            dry_run,
            idempotency_key,
        } => {
            if !all {
                return Err(CliClientError::Transport(
                    "pass --all to unwrap all wrapped servers, or use `mcp-pulse proxy unwrap <client> <server>`".into(),
                ));
            }
            let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
            session.send(Command::UnwrapAll { dry_run }, key).await
        }
    }
}

fn acquire_daemon_lock_exclusive_nonblocking(lock_path: &Path) -> Result<fs::File, String> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!("daemon.lock must not be a symlink: {}", lock_path.display())
            } else {
                format!("failed to open {}: {e}", lock_path.display())
            }
        })?;

    let fd = lock_file.as_raw_fd();
    let mut f_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut f_st) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if (f_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!(
            "daemon.lock is not a regular file: {}",
            lock_path.display()
        ));
    }
    if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Err(
                "mcp-pulsed is currently running; stop it before resolving quarantine".into(),
            );
        }
        return Err(err.to_string());
    }
    let c_path = std::ffi::CString::new(lock_path.as_os_str().as_encoded_bytes())
        .map_err(|_| "invalid lock_path NUL".to_string())?;
    let mut l_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::lstat(c_path.as_ptr(), &mut l_st) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if (l_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || l_st.st_dev != f_st.st_dev
        || l_st.st_ino != f_st.st_ino
    {
        return Err("daemon.lock failed post-flock fstat == lstat verification".into());
    }
    let _ = lock_file.set_len(0);
    let _ = writeln!(lock_file, "resolve-quarantine:{}", std::process::id());
    Ok(lock_file)
}

fn resolve_quarantine_offline(home: &Path, confirm: bool) -> Result<serde_json::Value, String> {
    let paths = AppPaths::resolve_with_home(home).map_err(|e| e.to_string())?;
    let has_err = paths.startup_error_path.exists();
    let has_journal = paths.journal_path.exists();

    if !has_err && !has_journal {
        return Ok(serde_json::json!({
            "quarantined": false,
            "startup_error_path": paths.startup_error_path,
            "message": "No startup quarantine or active WAL journal found",
        }));
    }

    let startup_err: Option<serde_json::Value> = if has_err {
        fs::read_to_string(&paths.startup_error_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
    } else {
        None
    };

    if !confirm {
        return Ok(serde_json::json!({
            "quarantined": has_err || has_journal,
            "resolved": false,
            "startup_error_path": paths.startup_error_path,
            "startup_error": startup_err,
            "journal_path": has_journal.then_some(&paths.journal_path),
            "hint": "Inspect backup/quarantine artifacts, then pass `--confirm` to archive and clear quarantine state while mcp-pulsed is stopped.",
        }));
    }

    let _lock = acquire_daemon_lock_exclusive_nonblocking(&paths.lock_path)?;

    if let Some(ref err_json) = startup_err {
        if err_json.get("code").and_then(|v| v.as_str()) == Some("SCHEMA_VERSION_TOO_NEW") {
            return Err(
                "Schema version is newer than supported by this build; upgrade mcp-pulsed instead of clearing quarantine.".into(),
            );
        }
    }

    fs::create_dir_all(&paths.backups_dir).map_err(|e| e.to_string())?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut archived = Vec::new();
    if has_err {
        let archive_path = paths
            .backups_dir
            .join(format!("daemon-startup-error.resolved-{ts}.json"));
        fs::copy(&paths.startup_error_path, &archive_path).map_err(|e| e.to_string())?;
        fs::remove_file(&paths.startup_error_path).map_err(|e| e.to_string())?;
        archived.push(archive_path);
    }

    if has_journal {
        if let Ok(raw) = fs::read_to_string(&paths.journal_path) {
            if let Ok(jval) = serde_json::from_str::<serde_json::Value>(&raw) {
                if jval.get("state").and_then(|v| v.as_str()) == Some("NeedsManualReview") {
                    let archive_j = paths.backups_dir.join(format!("tx.wal.resolved-{ts}.json"));
                    fs::copy(&paths.journal_path, &archive_j).map_err(|e| e.to_string())?;
                    fs::remove_file(&paths.journal_path).map_err(|e| e.to_string())?;
                    archived.push(archive_j);
                }
            }
        }
    }

    Ok(serde_json::json!({
        "quarantined": false,
        "resolved": true,
        "archived_to": archived,
        "next": "Run `mcp-pulse daemon start` to restart mcp-pulsed.",
    }))
}

fn new_idem_key() -> String {
    Uuid::new_v4().to_string()
}

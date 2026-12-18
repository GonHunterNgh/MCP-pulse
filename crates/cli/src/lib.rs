pub mod client;
pub mod launchd;
pub mod proxy_stub;
pub mod v2_5;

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
    validate_port_idempotency_key, BindExposureDto, Command, DevPortGroupDto, HandshakeReply,
    IpFamilyDto, KillJobAccepted, KillJobResult, KillJobState, KillPortOutcomeDto, KillPortPlanDto,
    KillPortResponse, ListDevPortsResponse, PortOwnerRef, PrepareKillPortResponse,
    ProtectionCompletenessDto, ProtectionTierDto, RemoteProbeResultDto, RuntimeHintDto,
    ServerToolsResponseDto, ToolCallStatsResponseDto, ToolPolicyEntryDto,
    VerificationCompletenessDto, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR,
};
use uuid::Uuid;

use client::{resolve_home, CliClientError, DaemonSession};
pub use v2_5::{
    parse_client_slug_arg, resolve_keychain_target, trim_single_trailing_newline, ListSortBy,
    ToolPolicyMode,
};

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
        /// Sort results descending by `tokens`, `mb`, or `calls` (default preserves daemon order)
        #[arg(long, value_enum)]
        sort: Option<ListSortBy>,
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
    /// Inspect, toggle, or probe 13-client MCP configurations via WAL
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
    /// Inspect same-UID listening TCP ports and owners safely
    Ports {
        #[arg(long)]
        compact: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        refresh: bool,
        #[arg(long)]
        strict: bool,
    },
    /// Safely preview or stop same-UID process(es) listening on a TCP port
    KillPort {
        port: u16,
        #[arg(long = "owner")]
        owners: Vec<String>,
        #[arg(long)]
        expect_risk: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        immediate_kill: bool,
        #[arg(long)]
        json: bool,
    },
    /// Inspect and govern per-server MCP tools, Token Tax, and rug-pull drift pinning
    Tools {
        #[command(subcommand)]
        action: ToolsSubcommand,
    },
    /// Manage macOS Keychain secret references locally (secrets never cross IPC or CLI argv)
    Keychain {
        #[command(subcommand)]
        action: KeychainSubcommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum McpSubcommand {
    List,
    Enable {
        #[arg(value_parser = parse_client_slug_arg)]
        client: String,
        server: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    Disable {
        #[arg(value_parser = parse_client_slug_arg)]
        client: String,
        server: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    DismissRestart {
        #[arg(value_parser = parse_client_slug_arg)]
        client: String,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Probe a configured remote MCP server endpoint on-demand (transport & RFC 9728 OAuth)
    Probe {
        #[arg(value_parser = parse_client_slug_arg)]
        client: String,
        server: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ToolsSubcommand {
    /// List cached tools, Token Tax, 24h call counts, policy mode, and poisoning flags
    List {
        server_id: String,
        #[arg(long)]
        compact: bool,
        #[arg(long)]
        json: bool,
    },
    /// Disable one or more tools for a wrapped server
    Disable {
        server_id: String,
        #[arg(required = true, num_args = 1..)]
        tool_names: Vec<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Enable one or more tools for a wrapped server
    Enable {
        server_id: String,
        #[arg(required = true, num_args = 1..)]
        tool_names: Vec<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Switch a wrapped server's tool filter mode between `denylist` and `allowlist`
    Mode {
        server_id: String,
        #[arg(value_enum)]
        mode: ToolPolicyMode,
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Reset all per-tool filters for a wrapped server back to defaults
    Reset {
        server_id: String,
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Enable or disable strict rug-pull drift blocking for a wrapped server
    StrictBlock {
        server_id: String,
        #[arg(long, action = ArgAction::Set)]
        enabled: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeychainSubcommand {
    /// Store a secret locally in macOS Keychain via --stdin or --env (NEVER as a positional arg)
    Set {
        /// Account name or full `keychain://<service>/<account>` URI
        name: String,
        /// Read secret value from stdin (strips a single trailing \r\n or \n)
        #[arg(long, conflicts_with = "env", required_unless_present = "env")]
        stdin: bool,
        /// Read secret value from an environment variable
        #[arg(
            long,
            value_name = "VAR",
            conflicts_with = "stdin",
            required_unless_present = "stdin"
        )]
        env: Option<String>,
        /// Keychain service name (defaults to `dev.mcppulse.secrets`)
        #[arg(long, value_name = "SERVICE")]
        service: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// List Keychain item names under a service locally (names only, zero secret data)
    List {
        /// Keychain service name (defaults to `dev.mcppulse.secrets`)
        #[arg(long, value_name = "SERVICE")]
        service: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Delete a secret locally from macOS Keychain (requires explicit --yes)
    Delete {
        /// Account name or full `keychain://<service>/<account>` URI
        name: String,
        /// Confirm permanent deletion of the Keychain item
        #[arg(long)]
        yes: bool,
        /// Keychain service name (defaults to `dev.mcppulse.secrets`)
        #[arg(long, value_name = "SERVICE")]
        service: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Bind an MCP server env key to a validated `keychain://...` reference via daemon WAL
    Bind {
        #[arg(value_parser = parse_client_slug_arg)]
        client: String,
        server: String,
        env_key: String,
        keychain_ref: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        json: bool,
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
        #[arg(long, value_parser = parse_client_slug_arg)]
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
        #[arg(long, value_parser = parse_client_slug_arg)]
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
        #[arg(value_parser = parse_client_slug_arg)]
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
        #[arg(value_parser = parse_client_slug_arg)]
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
        #[arg(value_parser = parse_client_slug_arg)]
        source_client: String,
        source_server: String,
        #[arg(
            long = "to",
            value_delimiter = ',',
            required = true,
            value_parser = parse_client_slug_arg
        )]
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
        #[arg(value_parser = parse_client_slug_arg)]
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
    /// Sleep all idle active wrapped proxy instances immediately
    SleepAll {
        #[arg(long)]
        idempotency_key: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Show metadata-only 24h tool call statistics and recent calls (zero args/bodies)
    Stats {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        compact: bool,
        #[arg(long)]
        json: bool,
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
            sort,
        } => {
            let (eff_fields, _) =
                v2_5::prepare_list_fields_for_sort(fields.clone(), *compact, *sort);
            let eff_limit = if sort.is_some() {
                compact.then_some(v2_5::LIST_SORT_FETCH_LIMIT)
            } else {
                limit.or_else(|| compact.then_some(10))
            };
            Some(Command::ListMcps {
                compact: *compact,
                fields: eff_fields,
                since_seq: *since_seq,
                limit: eff_limit,
            })
        }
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
            McpSubcommand::Probe { client, server, .. } => Some(Command::ProbeRemoteMcp {
                client: client.clone(),
                server_name: server.clone(),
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
            ProxySubcommand::SleepAll { .. } => Some(Command::ProxySleepAll),
            ProxySubcommand::Stats { server, limit, .. } => Some(Command::GetToolCallStats {
                server_id: server.clone(),
                limit: *limit,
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
        TopCommand::Ports { all, refresh, .. } => Some(Command::ListDevPorts {
            refresh: *refresh,
            include_all: *all,
        }),
        TopCommand::KillPort {
            port,
            owners,
            expect_risk,
            yes,
            dry_run,
            immediate_kill,
            ..
        } => {
            let parsed_owners = parse_owner_refs(owners).unwrap_or_default();
            if *yes && !*dry_run && !parsed_owners.is_empty() {
                Some(Command::KillPort {
                    plan_id: "contract-plan".to_string(),
                    confirm_nonce: None,
                })
            } else {
                Some(Command::PrepareKillPort {
                    snapshot_id: None,
                    port: *port,
                    target_owners: parsed_owners,
                    immediate_kill: *immediate_kill,
                    dry_run: true,
                    replay_probe_only: false,
                    expect_risk_digest: expect_risk.clone(),
                })
            }
        }
        TopCommand::Tools { action } => match action {
            ToolsSubcommand::List { server_id, .. } => Some(Command::ListServerTools {
                server_id: server_id.clone(),
            }),
            ToolsSubcommand::Disable {
                server_id,
                tool_names,
                ..
            } => Some(Command::SetServerToolPolicy {
                server_id: server_id.clone(),
                mode: None,
                set_tools: tool_names
                    .iter()
                    .map(|name| ToolPolicyEntryDto {
                        tool_name: name.clone(),
                        enabled: false,
                    })
                    .collect(),
                reset: false,
            }),
            ToolsSubcommand::Enable {
                server_id,
                tool_names,
                ..
            } => Some(Command::SetServerToolPolicy {
                server_id: server_id.clone(),
                mode: None,
                set_tools: tool_names
                    .iter()
                    .map(|name| ToolPolicyEntryDto {
                        tool_name: name.clone(),
                        enabled: true,
                    })
                    .collect(),
                reset: false,
            }),
            ToolsSubcommand::Mode {
                server_id, mode, ..
            } => Some(Command::SetServerToolPolicy {
                server_id: server_id.clone(),
                mode: Some(mode.as_str().to_string()),
                set_tools: Vec::new(),
                reset: false,
            }),
            ToolsSubcommand::Reset { server_id, .. } => Some(Command::SetServerToolPolicy {
                server_id: server_id.clone(),
                mode: None,
                set_tools: Vec::new(),
                reset: true,
            }),
            ToolsSubcommand::StrictBlock {
                server_id, enabled, ..
            } => Some(Command::SetToolPinStrictBlock {
                server_id: server_id.clone(),
                strict_block: *enabled,
                reload_only: false,
            }),
        },
        TopCommand::Keychain { action } => match action {
            KeychainSubcommand::Set { .. }
            | KeychainSubcommand::List { .. }
            | KeychainSubcommand::Delete { .. } => None,
            KeychainSubcommand::Bind {
                client,
                server,
                env_key,
                keychain_ref,
                dry_run,
                ..
            } => Some(Command::BindKeychainEnv {
                client: client.clone(),
                server_name: server.clone(),
                env_key: env_key.clone(),
                keychain_ref: keychain_ref.clone(),
                dry_run: *dry_run,
            }),
        },
    }
}

fn split_client_server_guess(target: &str, server_name: Option<&str>) -> (String, String) {
    if let Some(s) = server_name {
        return (v2_5::normalize_client_slug_lossy(target), s.to_string());
    }
    if let Some((c, s)) = target.split_once(':') {
        return (v2_5::normalize_client_slug_lossy(c), s.to_string());
    }
    if let Some((c, s)) = target.split_once("__") {
        return (v2_5::normalize_client_slug_lossy(c), s.to_string());
    }
    (v2_5::normalize_client_slug_lossy(target), String::new())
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

    // Local-only macOS Keychain FFI fast path: raw secrets NEVER start Tokio or touch IPC.
    if let TopCommand::Keychain { action } = &command {
        match action {
            KeychainSubcommand::Set {
                name,
                stdin,
                env,
                service,
                json,
            } => {
                return v2_5::handle_keychain_set_local(
                    name,
                    *stdin,
                    env.as_deref(),
                    service.as_deref(),
                    *json,
                );
            }
            KeychainSubcommand::List { service, json } => {
                return v2_5::handle_keychain_list_local(service.as_deref(), *json);
            }
            KeychainSubcommand::Delete {
                name,
                yes,
                service,
                json,
            } => {
                return v2_5::handle_keychain_delete_local(name, *yes, service.as_deref(), *json);
            }
            KeychainSubcommand::Bind { .. } => {}
        }
    }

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

    if let TopCommand::Ports {
        compact,
        json,
        all,
        refresh,
        strict,
    } = command
    {
        return handle_ports_cli(&home, compact, json, all, refresh, strict).await;
    }

    if let TopCommand::KillPort {
        port,
        owners,
        expect_risk,
        idempotency_key,
        yes,
        dry_run,
        immediate_kill,
        json,
    } = command
    {
        return handle_kill_port_cli(
            &home,
            port,
            owners,
            expect_risk,
            idempotency_key,
            yes,
            dry_run,
            immediate_kill,
            json,
        )
        .await;
    }

    if let TopCommand::Tools { action } = command {
        return handle_tools_cli(&home, action).await;
    }

    if let TopCommand::Keychain {
        action:
            KeychainSubcommand::Bind {
                client,
                server,
                env_key,
                keychain_ref,
                dry_run,
                idempotency_key,
                json,
            },
    } = command
    {
        return handle_keychain_bind_cli(
            &home,
            client,
            server,
            env_key,
            keychain_ref,
            dry_run,
            idempotency_key,
            json,
        )
        .await;
    }

    if let TopCommand::Mcp {
        action:
            McpSubcommand::Probe {
                client,
                server,
                json,
            },
    } = command
    {
        return handle_mcp_probe_cli(&home, client, server, json).await;
    }

    if let TopCommand::Proxy {
        action:
            Some(ProxySubcommand::Stats {
                server,
                limit,
                compact,
                json,
            }),
        ..
    } = command
    {
        return handle_proxy_stats_cli(&home, server, limit, compact, json).await;
    }

    if let TopCommand::Proxy {
        action:
            Some(ProxySubcommand::SleepAll {
                idempotency_key,
                json,
            }),
        ..
    } = command
    {
        return handle_proxy_sleep_all_cli(&home, idempotency_key, json).await;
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
        return Ok((v2_5::normalize_client_slug_lossy(target), s));
    }
    if let Some((c, s)) = target.split_once(':') {
        return Ok((v2_5::normalize_client_slug_lossy(c), s.to_string()));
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
        return Ok((v2_5::normalize_client_slug_lossy(c), s.to_string()));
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
            let val = session.send(Command::Status { compact }, None).await?;
            Ok(if compact {
                v2_5::prune_compact_status_value(val)
            } else {
                val
            })
        }
        TopCommand::List {
            compact,
            fields,
            since_seq,
            limit,
            sort,
        } => {
            let final_limit = limit.or_else(|| compact.then_some(10));
            let (req_fields, strip_field) =
                v2_5::prepare_list_fields_for_sort(fields, compact, sort);
            let req_limit = if sort.is_some() {
                compact.then_some(v2_5::LIST_SORT_FETCH_LIMIT)
            } else {
                final_limit
            };
            let val = session
                .send(
                    Command::ListMcps {
                        compact,
                        fields: req_fields,
                        since_seq,
                        limit: req_limit,
                    },
                    None,
                )
                .await?;
            let val = if compact {
                v2_5::prune_compact_list_value(val)
            } else {
                val
            };
            if sort.is_some() {
                Ok(v2_5::apply_list_sort_and_limit(
                    val,
                    sort,
                    final_limit,
                    strip_field,
                ))
            } else {
                Ok(val)
            }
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
            McpSubcommand::Probe { .. } => {
                unreachable!("handled before generic dispatch")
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
            ProxySubcommand::SleepAll { .. } | ProxySubcommand::Stats { .. } => {
                unreachable!("handled before generic dispatch")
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
        TopCommand::Ports { .. }
        | TopCommand::KillPort { .. }
        | TopCommand::Tools { .. }
        | TopCommand::Keychain { .. } => {
            unreachable!("handled before generic dispatch")
        }
    }
}

fn emit_v25_client_error(json_output: bool, err: &CliClientError) -> i32 {
    let exit_code = match err {
        CliClientError::Api(api) => match api.code {
            ErrorCode::ErrIdempotencyReconcileRequired | ErrorCode::ErrTxReconcileRequired => 4,
            ErrorCode::ErrInvalidArgument => 3,
            _ => 1,
        },
        _ => 1,
    };
    if json_output {
        println!("{}", err.to_json_value());
    } else {
        match err {
            CliClientError::Api(api) => {
                eprintln!("{:?}: {}", api.code, api.message);
                if let Some(ref hint) = api.hint {
                    eprintln!("hint: {hint}");
                }
            }
            other => {
                let v = other.to_json_value();
                eprintln!(
                    "{}",
                    v.get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("daemon client error")
                );
            }
        }
    }
    exit_code
}

async fn handle_tools_cli(home: &Path, action: ToolsSubcommand) -> i32 {
    let json = match &action {
        ToolsSubcommand::List { json, .. }
        | ToolsSubcommand::Disable { json, .. }
        | ToolsSubcommand::Enable { json, .. }
        | ToolsSubcommand::Mode { json, .. }
        | ToolsSubcommand::Reset { json, .. }
        | ToolsSubcommand::StrictBlock { json, .. } => *json,
    };
    let server_id_ref = match &action {
        ToolsSubcommand::List { server_id, .. }
        | ToolsSubcommand::Disable { server_id, .. }
        | ToolsSubcommand::Enable { server_id, .. }
        | ToolsSubcommand::Mode { server_id, .. }
        | ToolsSubcommand::Reset { server_id, .. }
        | ToolsSubcommand::StrictBlock { server_id, .. } => server_id.as_str(),
    };
    if server_id_ref.trim().is_empty() {
        emit_cli_error_value(
            json,
            ErrorCode::ErrInvalidArgument,
            "server_id must not be empty",
        );
        return 3;
    }

    let mut session = match DaemonSession::connect_or_kickstart(home).await {
        Ok(s) => s,
        Err(err) => return emit_v25_client_error(json, &err),
    };

    match action {
        ToolsSubcommand::List {
            server_id,
            compact,
            json,
        } => {
            let val = match session
                .send(Command::ListServerTools { server_id }, None)
                .await
            {
                Ok(v) => v,
                Err(err) => return emit_v25_client_error(json, &err),
            };
            if json {
                println!("{val}");
                return 0;
            }
            match serde_json::from_value::<ServerToolsResponseDto>(val) {
                Ok(resp) => {
                    println!("{}", v2_5::format_server_tools_human(&resp, compact));
                    0
                }
                Err(e) => {
                    emit_cli_error_value(
                        false,
                        ErrorCode::ErrInternal,
                        &format!("failed to decode ServerToolsResponseDto: {e}"),
                    );
                    1
                }
            }
        }
        ToolsSubcommand::Disable {
            server_id,
            tool_names,
            idempotency_key,
            json,
        } => {
            let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
            let set_tools = tool_names
                .into_iter()
                .map(|tool_name| ToolPolicyEntryDto {
                    tool_name,
                    enabled: false,
                })
                .collect();
            let val = match session
                .send(
                    Command::SetServerToolPolicy {
                        server_id: server_id.clone(),
                        mode: None,
                        set_tools,
                        reset: false,
                    },
                    key,
                )
                .await
            {
                Ok(v) => v,
                Err(err) => return emit_v25_client_error(json, &err),
            };
            if json {
                println!("{val}");
            } else {
                println!(
                    "{}",
                    v2_5::format_tool_policy_update_human(&server_id, &val)
                );
            }
            0
        }
        ToolsSubcommand::Enable {
            server_id,
            tool_names,
            idempotency_key,
            json,
        } => {
            let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
            let set_tools = tool_names
                .into_iter()
                .map(|tool_name| ToolPolicyEntryDto {
                    tool_name,
                    enabled: true,
                })
                .collect();
            let val = match session
                .send(
                    Command::SetServerToolPolicy {
                        server_id: server_id.clone(),
                        mode: None,
                        set_tools,
                        reset: false,
                    },
                    key,
                )
                .await
            {
                Ok(v) => v,
                Err(err) => return emit_v25_client_error(json, &err),
            };
            if json {
                println!("{val}");
            } else {
                println!(
                    "{}",
                    v2_5::format_tool_policy_update_human(&server_id, &val)
                );
            }
            0
        }
        ToolsSubcommand::Mode {
            server_id,
            mode,
            idempotency_key,
            json,
        } => {
            let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
            let val = match session
                .send(
                    Command::SetServerToolPolicy {
                        server_id: server_id.clone(),
                        mode: Some(mode.as_str().to_string()),
                        set_tools: Vec::new(),
                        reset: false,
                    },
                    key,
                )
                .await
            {
                Ok(v) => v,
                Err(err) => return emit_v25_client_error(json, &err),
            };
            if json {
                println!("{val}");
            } else {
                println!(
                    "{}",
                    v2_5::format_tool_policy_update_human(&server_id, &val)
                );
            }
            0
        }
        ToolsSubcommand::Reset {
            server_id,
            idempotency_key,
            json,
        } => {
            let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
            let val = match session
                .send(
                    Command::SetServerToolPolicy {
                        server_id: server_id.clone(),
                        mode: None,
                        set_tools: Vec::new(),
                        reset: true,
                    },
                    key,
                )
                .await
            {
                Ok(v) => v,
                Err(err) => return emit_v25_client_error(json, &err),
            };
            if json {
                println!("{val}");
            } else {
                println!(
                    "{}",
                    v2_5::format_tool_policy_update_human(&server_id, &val)
                );
            }
            0
        }
        ToolsSubcommand::StrictBlock {
            server_id,
            enabled,
            idempotency_key,
            json,
        } => {
            let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
            let val = match session
                .send(
                    Command::SetToolPinStrictBlock {
                        server_id: server_id.clone(),
                        strict_block: enabled,
                        reload_only: false,
                    },
                    key,
                )
                .await
            {
                Ok(v) => v,
                Err(err) => return emit_v25_client_error(json, &err),
            };
            if json {
                println!("{val}");
            } else {
                println!(
                    "{}",
                    v2_5::format_strict_block_update_human(&server_id, enabled, &val)
                );
            }
            0
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_keychain_bind_cli(
    home: &Path,
    client: String,
    server: String,
    env_key: String,
    keychain_ref: String,
    dry_run: bool,
    idempotency_key: Option<String>,
    json: bool,
) -> i32 {
    if server.trim().is_empty() {
        emit_cli_error_value(
            json,
            ErrorCode::ErrInvalidArgument,
            "server name must not be empty",
        );
        return 3;
    }
    if let Err(msg) = v2_5::validate_env_key(&env_key) {
        emit_cli_error_value(json, ErrorCode::ErrInvalidArgument, &msg);
        return 3;
    }
    // Validate `keychain://...` URI locally BEFORE touching IPC.
    if let Err(msg) = v2_5::validate_keychain_bind_ref(&keychain_ref) {
        emit_cli_error_value(json, ErrorCode::ErrInvalidArgument, &msg);
        return 3;
    }

    let mut session = match DaemonSession::connect_or_kickstart(home).await {
        Ok(s) => s,
        Err(err) => return emit_v25_client_error(json, &err),
    };
    let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
    let trimmed_ref = keychain_ref.trim().to_string();
    let trimmed_env = env_key.trim().to_string();
    let (mut val, replayed) = match session
        .send_with_meta(
            Command::BindKeychainEnv {
                client: client.clone(),
                server_name: server.clone(),
                env_key: trimmed_env.clone(),
                keychain_ref: trimmed_ref.clone(),
                dry_run,
            },
            key,
        )
        .await
    {
        Ok(res) => res,
        Err(err) => return emit_v25_client_error(json, &err),
    };
    if json {
        if replayed {
            if let Some(obj) = val.as_object_mut() {
                obj.insert("replayed".to_string(), serde_json::Value::Bool(true));
            }
        }
        println!("{val}");
    } else {
        println!(
            "{}",
            v2_5::format_keychain_bind_human(
                &client,
                &server,
                &trimmed_env,
                &trimmed_ref,
                dry_run,
                replayed,
                &val,
            )
        );
    }
    0
}

async fn handle_proxy_stats_cli(
    home: &Path,
    server: Option<String>,
    limit: Option<u32>,
    compact: bool,
    json: bool,
) -> i32 {
    let mut session = match DaemonSession::connect_or_kickstart(home).await {
        Ok(s) => s,
        Err(err) => return emit_v25_client_error(json, &err),
    };
    let val = match session
        .send(
            Command::GetToolCallStats {
                server_id: server,
                limit,
            },
            None,
        )
        .await
    {
        Ok(v) => v,
        Err(err) => return emit_v25_client_error(json, &err),
    };
    if json {
        println!("{val}");
        return 0;
    }
    match serde_json::from_value::<ToolCallStatsResponseDto>(val) {
        Ok(resp) => {
            println!("{}", v2_5::format_tool_call_stats_human(&resp, compact));
            0
        }
        Err(e) => {
            emit_cli_error_value(
                false,
                ErrorCode::ErrInternal,
                &format!("failed to decode ToolCallStatsResponseDto: {e}"),
            );
            1
        }
    }
}

async fn handle_proxy_sleep_all_cli(
    home: &Path,
    idempotency_key: Option<String>,
    json: bool,
) -> i32 {
    let mut session = match DaemonSession::connect_or_kickstart(home).await {
        Ok(s) => s,
        Err(err) => return emit_v25_client_error(json, &err),
    };
    let key = Some(idempotency_key.unwrap_or_else(new_idem_key));
    let val = match session.send(Command::ProxySleepAll, key).await {
        Ok(v) => v,
        Err(err) => return emit_v25_client_error(json, &err),
    };
    if json {
        println!("{val}");
    } else {
        println!("{}", v2_5::format_proxy_sleep_all_human(&val));
    }
    0
}

async fn handle_mcp_probe_cli(home: &Path, client: String, server: String, json: bool) -> i32 {
    if server.trim().is_empty() {
        emit_cli_error_value(
            json,
            ErrorCode::ErrInvalidArgument,
            "server name must not be empty",
        );
        return 3;
    }
    let mut session = match DaemonSession::connect_or_kickstart(home).await {
        Ok(s) => s,
        Err(err) => return emit_v25_client_error(json, &err),
    };
    let val = match session
        .send(
            Command::ProbeRemoteMcp {
                client,
                server_name: server,
            },
            None,
        )
        .await
    {
        Ok(v) => v,
        Err(err) => return emit_v25_client_error(json, &err),
    };
    if json {
        println!("{val}");
        return 0;
    }
    match serde_json::from_value::<RemoteProbeResultDto>(val) {
        Ok(resp) => {
            println!("{}", v2_5::format_remote_probe_human(&resp));
            0
        }
        Err(e) => {
            emit_cli_error_value(
                false,
                ErrorCode::ErrInternal,
                &format!("failed to decode RemoteProbeResultDto: {e}"),
            );
            1
        }
    }
}

fn parse_owner_refs(raw: &[String]) -> Result<Vec<PortOwnerRef>, String> {
    if raw.len() > 32 {
        return Err("at most 32 --owner flags may be specified".to_string());
    }
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let Some((pid_str, start_str)) = item.split_once(':') else {
            return Err(format!(
                "invalid --owner '{item}': expected <pid>:<start_abstime>"
            ));
        };
        if pid_str.is_empty() || start_str.is_empty() {
            return Err(format!(
                "invalid --owner '{item}': expected <pid>:<start_abstime>"
            ));
        }
        let pid = pid_str
            .parse::<u32>()
            .map_err(|_| format!("invalid --owner pid in '{item}'"))?;
        if pid <= 1 {
            return Err(format!("invalid --owner pid {pid} in '{item}'"));
        }
        let start_abstime = start_str
            .parse::<u64>()
            .map_err(|_| format!("invalid --owner start_abstime in '{item}'"))?;
        out.push(PortOwnerRef { pid, start_abstime });
    }
    Ok(out)
}

fn format_ip_family(f: IpFamilyDto) -> &'static str {
    match f {
        IpFamilyDto::Ipv4 => "ipv4",
        IpFamilyDto::Ipv6 => "ipv6",
    }
}

fn format_exposure(e: BindExposureDto) -> &'static str {
    match e {
        BindExposureDto::Loopback => "loopback",
        BindExposureDto::AllInterfaces => "all_interfaces",
        BindExposureDto::SpecificInterface => "specific_interface",
    }
}

fn format_runtime_hint(r: RuntimeHintDto) -> &'static str {
    match r {
        RuntimeHintDto::Node => "node",
        RuntimeHintDto::Bun => "bun",
        RuntimeHintDto::Deno => "deno",
        RuntimeHintDto::Python => "python",
        RuntimeHintDto::Ruby => "ruby",
        RuntimeHintDto::Java => "java",
        RuntimeHintDto::Go => "go",
        RuntimeHintDto::Php => "php",
        RuntimeHintDto::Vite => "vite",
        RuntimeHintDto::Next => "next",
        RuntimeHintDto::Nuxt => "nuxt",
        RuntimeHintDto::Webpack => "webpack",
        RuntimeHintDto::Esbuild => "esbuild",
        RuntimeHintDto::Tsx => "tsx",
        RuntimeHintDto::Uvicorn => "uvicorn",
        RuntimeHintDto::Gunicorn => "gunicorn",
        RuntimeHintDto::Django => "django",
        RuntimeHintDto::Flask => "flask",
        RuntimeHintDto::Fastapi => "fastapi",
        RuntimeHintDto::Rails => "rails",
        RuntimeHintDto::Cargo => "cargo",
        RuntimeHintDto::Spring => "spring",
        RuntimeHintDto::Postgres => "postgres",
        RuntimeHintDto::Mysql => "mysql",
        RuntimeHintDto::Redis => "redis",
        RuntimeHintDto::Mongo => "mongo",
        RuntimeHintDto::Docker => "docker",
        RuntimeHintDto::Chrome => "chrome",
        RuntimeHintDto::Unknown => "unknown",
    }
}

fn map_ports_api_error_exit_code(code: ErrorCode) -> i32 {
    match code {
        ErrorCode::ErrPortProtected | ErrorCode::ErrForbiddenProtectedTarget => 2,
        ErrorCode::ErrInvalidArgument
        | ErrorCode::ErrMissingIdempotencyKey
        | ErrorCode::ErrPortNotFound
        | ErrorCode::ErrPortMultiOwner
        | ErrorCode::ErrPortSnapshotStale
        | ErrorCode::ErrPortOwnerChanged
        | ErrorCode::ErrPortPartialScan
        | ErrorCode::ErrPortRateLimited => 3,
        ErrorCode::ErrIdempotencyConflict
        | ErrorCode::ErrIdempotencyReconcileRequired
        | ErrorCode::ErrTxReconcileRequired
        | ErrorCode::ErrTxInProgress => 4,
        ErrorCode::ErrPortBusyRetryable => 6,
        _ => 1,
    }
}

fn map_kill_port_response_exit_code(resp: &KillPortResponse) -> i32 {
    if resp.persistence_warning.is_some() {
        4
    } else if resp.outcome == KillPortOutcomeDto::FreedObserved
        && resp.verification_completeness == VerificationCompletenessDto::SameUidComplete
    {
        0
    } else {
        5
    }
}

pub(crate) fn emit_cli_error_value(json_output: bool, code: ErrorCode, message: &str) {
    if json_output {
        let code_val = serde_json::to_value(code)
            .unwrap_or_else(|_| serde_json::Value::String("ERR_INTERNAL".into()));
        println!(
            "{}",
            serde_json::json!({
                "error": code_val,
                "code": code_val,
                "message": message,
            })
        );
    } else {
        eprintln!("{code:?}: {message}");
    }
}

fn emit_ports_client_error(json_output: bool, err: &CliClientError) -> i32 {
    let mut normalized_api = None;
    let exit_code = match err {
        CliClientError::Api(api) => {
            if api.code == ErrorCode::ErrUnsupportedCommand {
                let mut cloned = (**api).clone();
                if !cloned.message.contains("Dev Ports requires daemon v2.4+") {
                    cloned.message =
                        format!("Dev Ports requires daemon v2.4+ ({})", cloned.message);
                }
                normalized_api = Some(CliClientError::Api(Box::new(cloned)));
                1
            } else {
                map_ports_api_error_exit_code(api.code)
            }
        }
        _ => 1,
    };
    let to_emit = normalized_api.as_ref().unwrap_or(err);
    if json_output {
        println!("{}", to_emit.to_json_value());
    } else {
        match to_emit {
            CliClientError::Api(api) => {
                eprintln!("{:?}: {}", api.code, api.message);
                if let Some(ref hint) = api.hint {
                    eprintln!("hint: {hint}");
                }
            }
            other => {
                let v = other.to_json_value();
                eprintln!(
                    "{}",
                    v.get("message")
                        .and_then(|m| m.as_str())
                        .unwrap_or("daemon client error")
                );
            }
        }
    }
    exit_code
}

async fn ensure_daemon_supports_dev_ports(
    session: &mut DaemonSession,
    json_output: bool,
) -> Result<(), i32> {
    match session
        .send(
            Command::Handshake {
                client_major: IPC_PROTOCOL_MAJOR,
                client_minor: IPC_PROTOCOL_MINOR,
                client_version: env!("CARGO_PKG_VERSION").to_string(),
            },
            None,
        )
        .await
    {
        Ok(val) => {
            let Ok(hs) = serde_json::from_value::<HandshakeReply>(val) else {
                emit_cli_error_value(
                    json_output,
                    ErrorCode::ErrInternal,
                    "invalid handshake reply from daemon",
                );
                return Err(1);
            };
            if hs.daemon_major != IPC_PROTOCOL_MAJOR
                || hs.daemon_minor < 4
                || !hs.capabilities.iter().any(|c| c == "dev_ports")
            {
                emit_cli_error_value(
                    json_output,
                    ErrorCode::ErrUnsupportedCommand,
                    &format!(
                        "Dev Ports requires daemon v2.4+ (connected daemon reports v{}.{})",
                        hs.daemon_major, hs.daemon_minor
                    ),
                );
                return Err(1);
            }
            Ok(())
        }
        Err(err) => Err(emit_ports_client_error(json_output, &err)),
    }
}

fn print_dev_ports_human(resp: &ListDevPortsResponse, compact: bool) {
    if resp.groups.is_empty() {
        println!("No same-UID listening TCP ports matched filter.");
    } else {
        for group in &resp.groups {
            let lan_badge = if group.any_lan_exposed { " [LAN]" } else { "" };
            let dev_badge = if group.is_known_dev_port_hint {
                " [dev]"
            } else {
                ""
            };
            if !compact {
                println!(
                    "PORT {}{}{} (total_rss={}MB)",
                    group.port, lan_badge, dev_badge, group.total_rss_mb
                );
            }
            for sock in &group.sockets {
                for owner in &sock.owners {
                    let prot_badge = match owner.protection {
                        ProtectionTierDto::Unprotected => "",
                        ProtectionTierDto::ProtectedOverrideableByUi => " [PROTECTED]",
                        ProtectionTierDto::AbsoluteHardDeny => " [PROTECTED:HARD_DENY]",
                    };
                    if compact {
                        println!(
                            "{}\t{}:{}\t{}\t{}\t{}MB\t{}:{}{}",
                            group.port,
                            owner.pid,
                            owner.start_abstime,
                            owner.exe_basename,
                            format_runtime_hint(owner.runtime_hint),
                            owner.rss_mb,
                            sock.bind_addr,
                            format_exposure(sock.exposure),
                            prot_badge
                        );
                    } else {
                        println!(
                            "  {}:{} {} (runtime={}, rss={}MB, bind={} [{}], protection={:?}{}{}, collateral_ports={})",
                            owner.pid,
                            owner.start_abstime,
                            owner.exe_basename,
                            format_runtime_hint(owner.runtime_hint),
                            owner.rss_mb,
                            sock.bind_addr,
                            format_exposure(sock.exposure),
                            owner.protection,
                            owner
                                .protection_reason_code
                                .as_deref()
                                .map(|r| format!(": {r}"))
                                .unwrap_or_default(),
                            prot_badge,
                            owner.collateral_ports_count
                        );
                    }
                }
            }
        }
    }

    if resp.other_uid_pids_skipped > 0 {
        println!(
            "Note: Same-UID scope only ({} other-UID PID(s) skipped).",
            resp.other_uid_pids_skipped
        );
    }
    if resp.verification_completeness == VerificationCompletenessDto::SameUidPartial {
        println!("Warning: SameUidPartial scan ({:?}).", resp.partial_reasons);
    }
}

async fn handle_ports_cli(
    home: &Path,
    compact: bool,
    json: bool,
    all: bool,
    refresh: bool,
    strict: bool,
) -> i32 {
    let mut session = match DaemonSession::connect_or_kickstart(home).await {
        Ok(s) => s,
        Err(err) => {
            if json {
                println!("{}", err.to_json_value());
            } else {
                eprintln!("{}", err.to_json_value());
            }
            return 1;
        }
    };

    if let Err(code) = ensure_daemon_supports_dev_ports(&mut session, json).await {
        return code;
    }

    let val = match session
        .send(
            Command::ListDevPorts {
                refresh,
                include_all: all,
            },
            None,
        )
        .await
    {
        Ok(v) => v,
        Err(err) => return emit_ports_client_error(json, &err),
    };

    let Ok(resp) = serde_json::from_value::<ListDevPortsResponse>(val) else {
        emit_cli_error_value(
            json,
            ErrorCode::ErrInternal,
            "failed to decode ListDevPortsResponse",
        );
        return 1;
    };

    if json {
        println!(
            "{}",
            serde_json::to_value(&resp).unwrap_or(serde_json::Value::Null)
        );
    } else {
        print_dev_ports_human(&resp, compact);
    }

    if strict && resp.verification_completeness == VerificationCompletenessDto::SameUidPartial {
        5
    } else {
        0
    }
}

fn format_exact_kill_command(plan: &KillPortPlanDto, idempotency_key: &str) -> String {
    let mut parts = vec![format!("mcp-pulse kill-port {}", plan.port)];
    for owner in &plan.verified_owners {
        parts.push(format!("--owner {}:{}", owner.pid, owner.start_abstime));
    }
    parts.push(format!("--expect-risk {}", plan.risk_digest));
    if plan.immediate_kill {
        parts.push("--immediate-kill".to_string());
    }
    parts.push(format!("--idempotency-key {idempotency_key}"));
    parts.push("--yes".to_string());
    parts.join(" ")
}

fn print_kill_port_plan_preview_human(plan: &KillPortPlanDto) {
    println!(
        "Port {} preview (total_rss={}MB, aggregate_protection={:?}, completeness={:?}, risk_digest={})",
        plan.port,
        plan.target_rss_mb,
        plan.aggregate_protection,
        plan.protection_completeness,
        plan.risk_digest
    );
    if plan.immediate_kill {
        println!("  Mode: IMMEDIATE SIGKILL (skips graceful SIGTERM + 3s grace)");
    }
    if plan.subset_leaves_remaining_owners {
        println!(
            "  WARNING: subset_leaves_remaining_owners — unselected listener(s) will remain on port {}",
            plan.port
        );
    }
    if let Some(ref w) = plan.warning_code {
        println!("  Warning code: {w}");
    }
    if let Some(ref sup) = plan.supervisor_hint_code {
        println!("  Supervisor hint: {sup}");
    }
    for owner in &plan.verified_owners {
        println!(
            "  Owner {}:{} ({}, runtime={}, rss={}MB, protection={:?}{}, completeness={:?}, supervisor={:?})",
            owner.pid,
            owner.start_abstime,
            owner.exe_basename,
            format_runtime_hint(owner.runtime_hint),
            owner.rss_mb,
            owner.protection,
            owner
                .protection_reason_code
                .as_deref()
                .map(|c| format!(": {c}"))
                .unwrap_or_default(),
            owner.protection_completeness,
            owner.supervisor_tier
        );
        let endpoints: Vec<String> = owner
            .target_endpoints
            .iter()
            .map(|ep| {
                format!(
                    "{}:{} ({}, {})",
                    ep.bind_addr,
                    plan.port,
                    format_ip_family(ep.family),
                    format_exposure(ep.exposure)
                )
            })
            .collect();
        println!("    target_endpoints: [{}]", endpoints.join(", "));
        if owner.other_listening_ports_truncated {
            println!(
                "    collateral_ports_count: {} (other_listening_ports truncated; showing {:?} of {})",
                owner.collateral_ports_count,
                owner.other_listening_ports,
                owner.collateral_ports_count
            );
        } else {
            println!(
                "    collateral_ports_count: {}, other_listening_ports: {:?}",
                owner.collateral_ports_count, owner.other_listening_ports
            );
        }
        if !owner.protected_collateral_ports.is_empty() {
            println!(
                "    protected_collateral_ports: {:?}",
                owner.protected_collateral_ports
            );
        }
    }
}

fn print_kill_port_response_human(resp: &KillPortResponse) {
    println!(
        "Port {}: outcome={:?}, scope={}, completeness={:?}, respawn_suspected={}, target_rss={}MB",
        resp.port,
        resp.outcome,
        resp.verification_scope,
        resp.verification_completeness,
        resp.respawn_suspected,
        resp.target_rss_mb
    );
    for owner in &resp.per_owner_results {
        println!(
            "  owner {}:{} ({}): {:?}",
            owner.pid, owner.start_abstime, owner.exe_basename, owner.result
        );
    }
    if !resp.remaining_sockets.is_empty() {
        println!("  remaining_sockets: {}", resp.remaining_sockets.len());
    }
    if resp.other_uid_pids_skipped > 0 {
        println!(
            "Note: Same-UID scope only ({} other-UID PID(s) skipped).",
            resp.other_uid_pids_skipped
        );
    }
    if let Some(ref w) = resp.persistence_warning {
        eprintln!("Warning (persistence_warning): {w}");
    }
    if let Some(ref w) = resp.audit_warning {
        eprintln!("Warning (audit_warning): {w}");
    }
}

fn handle_preview_response(plan: &KillPortPlanDto, json: bool) -> i32 {
    let is_protected = plan.aggregate_protection != ProtectionTierDto::Unprotected
        || plan.protection_completeness == ProtectionCompletenessDto::IdentityOrRegistryUnknown;
    let is_collateral_unknown =
        plan.protection_completeness == ProtectionCompletenessDto::CollateralUnknown;

    if is_protected {
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "kind": "preview",
                    "error": "ERR_PORT_PROTECTED",
                    "code": "ERR_PORT_PROTECTED",
                    "message": "target port owner is protected and cannot be killed from CLI",
                    "plan": plan,
                })
            );
        } else {
            print_kill_port_plan_preview_human(plan);
            eprintln!("ERR_PORT_PROTECTED: target owner is protected (NO kill command emitted).");
        }
        return 2;
    }

    if is_collateral_unknown {
        if json {
            println!(
                "{}",
                serde_json::json!({
                    "kind": "preview",
                    "error": "ERR_PORT_PARTIAL_SCAN",
                    "code": "ERR_PORT_PARTIAL_SCAN",
                    "message": "collateral listening ports could not be fully enumerated (CLI fails closed)",
                    "plan": plan,
                })
            );
        } else {
            print_kill_port_plan_preview_human(plan);
            eprintln!(
                "ERR_PORT_PARTIAL_SCAN: collateral listening ports incomplete (NO kill command emitted)."
            );
        }
        return 3;
    }

    let suggested_key = new_idem_key();
    let kill_command = format_exact_kill_command(plan, &suggested_key);
    if json {
        println!(
            "{}",
            serde_json::json!({
                "kind": "preview",
                "plan": plan,
                "kill_command": kill_command,
            })
        );
    } else {
        print_kill_port_plan_preview_human(plan);
        println!("\nRun with exact binding:\n  {kill_command}");
    }
    0
}

#[allow(clippy::too_many_arguments)]
async fn handle_kill_port_cli(
    home: &Path,
    port: u16,
    owners: Vec<String>,
    expect_risk: Option<String>,
    idempotency_key: Option<String>,
    yes: bool,
    dry_run: bool,
    immediate_kill: bool,
    json: bool,
) -> i32 {
    if port == 0 {
        emit_cli_error_value(
            json,
            ErrorCode::ErrInvalidArgument,
            "port must be 1..=65535",
        );
        return 3;
    }
    if dry_run && yes {
        emit_cli_error_value(
            json,
            ErrorCode::ErrInvalidArgument,
            "cannot specify both --dry-run and --yes",
        );
        return 3;
    }
    let parsed_owners = match parse_owner_refs(&owners) {
        Ok(v) => v,
        Err(msg) => {
            emit_cli_error_value(json, ErrorCode::ErrInvalidArgument, &msg);
            return 3;
        }
    };
    if yes && parsed_owners.is_empty() {
        emit_cli_error_value(
            json,
            ErrorCode::ErrInvalidArgument,
            "--yes requires at least one explicit --owner <pid>:<start_abstime>",
        );
        return 3;
    }
    if let Some(ref digest) = expect_risk {
        if digest.trim().is_empty() {
            emit_cli_error_value(
                json,
                ErrorCode::ErrInvalidArgument,
                "--expect-risk must not be empty",
            );
            return 3;
        }
    }
    if let Some(ref key) = idempotency_key {
        if !validate_port_idempotency_key(key) {
            emit_cli_error_value(
                json,
                ErrorCode::ErrInvalidArgument,
                "invalid --idempotency-key format",
            );
            return 3;
        }
    }

    let eff_key = if yes {
        let key = idempotency_key.unwrap_or_else(new_idem_key);
        // MUST print idempotency_key to stderr BEFORE sending RPC (even under --json).
        eprintln!("idempotency_key={key}");
        Some(key)
    } else {
        None
    };

    let mut session = match DaemonSession::connect_or_kickstart(home).await {
        Ok(s) => s,
        Err(err) => {
            if json {
                println!("{}", err.to_json_value());
            } else {
                eprintln!("{}", err.to_json_value());
            }
            return 1;
        }
    };

    if let Err(code) = ensure_daemon_supports_dev_ports(&mut session, json).await {
        return code;
    }

    if !yes {
        // Dry-run path (`!yes` or explicit `--dry-run`).
        let prep = session
            .send(
                Command::PrepareKillPort {
                    snapshot_id: None,
                    port,
                    target_owners: parsed_owners.clone(),
                    immediate_kill,
                    dry_run: true,
                    replay_probe_only: false,
                    expect_risk_digest: expect_risk,
                },
                None,
            )
            .await;

        match prep {
            Ok(val) => match serde_json::from_value::<PrepareKillPortResponse>(val) {
                Ok(PrepareKillPortResponse::Preview { plan }) => {
                    return handle_preview_response(&plan, json);
                }
                Ok(other) => {
                    emit_cli_error_value(
                        json,
                        ErrorCode::ErrInternal,
                        &format!("unexpected prepare preview variant: {other:?}"),
                    );
                    return 1;
                }
                Err(e) => {
                    emit_cli_error_value(
                        json,
                        ErrorCode::ErrInternal,
                        &format!("failed to decode PrepareKillPortResponse: {e}"),
                    );
                    return 1;
                }
            },
            Err(CliClientError::Api(ref api))
                if api.code == ErrorCode::ErrPortMultiOwner && parsed_owners.is_empty() =>
            {
                // Multi-owner without `--owner`: inspect & display preview of ALL owners, emit NO kill command, exit 3.
                if let Ok(list_val) = session
                    .send(
                        Command::ListDevPorts {
                            refresh: true,
                            include_all: true,
                        },
                        None,
                    )
                    .await
                {
                    if let Ok(list_resp) = serde_json::from_value::<ListDevPortsResponse>(list_val)
                    {
                        if let Some(group) = list_resp.groups.into_iter().find(|g| g.port == port) {
                            let mut seen = std::collections::BTreeSet::new();
                            let mut all_owners = Vec::new();
                            for sock in &group.sockets {
                                for o in &sock.owners {
                                    if seen.insert((o.pid, o.start_abstime)) {
                                        all_owners.push(PortOwnerRef {
                                            pid: o.pid,
                                            start_abstime: o.start_abstime,
                                        });
                                    }
                                }
                            }
                            if !all_owners.is_empty() {
                                if let Ok(preview_val) = session
                                    .send(
                                        Command::PrepareKillPort {
                                            snapshot_id: Some(list_resp.snapshot_id),
                                            port,
                                            target_owners: all_owners,
                                            immediate_kill,
                                            dry_run: true,
                                            replay_probe_only: false,
                                            expect_risk_digest: None,
                                        },
                                        None,
                                    )
                                    .await
                                {
                                    if let Ok(PrepareKillPortResponse::Preview { plan }) =
                                        serde_json::from_value::<PrepareKillPortResponse>(
                                            preview_val,
                                        )
                                    {
                                        if json {
                                            println!(
                                                "{}",
                                                serde_json::json!({
                                                    "error": "ERR_PORT_MULTI_OWNER",
                                                    "code": "ERR_PORT_MULTI_OWNER",
                                                    "message": api.message,
                                                    "preview": plan,
                                                })
                                            );
                                        } else {
                                            eprintln!("ERR_PORT_MULTI_OWNER: {}", api.message);
                                            print_kill_port_plan_preview_human(&plan);
                                        }
                                        return 3;
                                    }
                                }
                            }
                            return emit_multi_owner_group_fallback(json, api, &group);
                        }
                    }
                }
                return emit_ports_client_error(json, &CliClientError::Api(api.clone()));
            }
            Err(err) => return emit_ports_client_error(json, &err),
        }
    }

    // Direct `--yes --owner ...` path:
    // Step 1: replay_probe_only BEFORE ListDevPorts (returns completed replay even after target died).
    let key = eff_key.expect("eff_key present under --yes");
    let probe_val = match session
        .send(
            Command::PrepareKillPort {
                snapshot_id: None,
                port,
                target_owners: parsed_owners.clone(),
                immediate_kill,
                dry_run: false,
                replay_probe_only: true,
                expect_risk_digest: expect_risk.clone(),
            },
            Some(key.clone()),
        )
        .await
    {
        Ok(v) => v,
        Err(err) => return emit_ports_client_error(json, &err),
    };

    match serde_json::from_value::<PrepareKillPortResponse>(probe_val) {
        Ok(PrepareKillPortResponse::Replayed { response }) => {
            return emit_kill_port_success(&response, json);
        }
        Ok(PrepareKillPortResponse::ReplayedError { error }) => {
            return emit_ports_client_error(json, &CliClientError::Api(Box::new(error)));
        }
        Ok(PrepareKillPortResponse::NotFoundProceed) => {}
        Ok(other) => {
            emit_cli_error_value(
                json,
                ErrorCode::ErrInternal,
                &format!("unexpected replay_probe_only response: {other:?}"),
            );
            return 1;
        }
        Err(e) => {
            emit_cli_error_value(
                json,
                ErrorCode::ErrInternal,
                &format!("failed to decode replay_probe_only response: {e}"),
            );
            return 1;
        }
    }

    // Step 2: Obtain fresh snapshot_id via ListDevPorts.
    let list_val = match session
        .send(
            Command::ListDevPorts {
                refresh: true,
                include_all: true,
            },
            None,
        )
        .await
    {
        Ok(v) => v,
        Err(err) => return emit_ports_client_error(json, &err),
    };
    let Ok(list_resp) = serde_json::from_value::<ListDevPortsResponse>(list_val) else {
        emit_cli_error_value(
            json,
            ErrorCode::ErrInternal,
            "failed to decode ListDevPortsResponse",
        );
        return 1;
    };

    // Step 3: PrepareKillPort(dry_run=false) binding plan to key & expect_risk_digest.
    let prep_val = match session
        .send(
            Command::PrepareKillPort {
                snapshot_id: Some(list_resp.snapshot_id),
                port,
                target_owners: parsed_owners,
                immediate_kill,
                dry_run: false,
                replay_probe_only: false,
                expect_risk_digest: expect_risk,
            },
            Some(key.clone()),
        )
        .await
    {
        Ok(v) => v,
        Err(err) => return emit_ports_client_error(json, &err),
    };

    let plan = match serde_json::from_value::<PrepareKillPortResponse>(prep_val) {
        Ok(PrepareKillPortResponse::Replayed { response }) => {
            return emit_kill_port_success(&response, json);
        }
        Ok(PrepareKillPortResponse::ReplayedError { error }) => {
            return emit_ports_client_error(json, &CliClientError::Api(Box::new(error)));
        }
        Ok(PrepareKillPortResponse::Prepared { plan }) => plan,
        Ok(other) => {
            emit_cli_error_value(
                json,
                ErrorCode::ErrInternal,
                &format!("unexpected prepare response: {other:?}"),
            );
            return 1;
        }
        Err(e) => {
            emit_cli_error_value(
                json,
                ErrorCode::ErrInternal,
                &format!("failed to decode PrepareKillPortResponse: {e}"),
            );
            return 1;
        }
    };

    let Some(plan_id) = plan.plan_id else {
        emit_cli_error_value(
            json,
            ErrorCode::ErrInternal,
            "daemon returned Prepared plan without plan_id",
        );
        return 1;
    };

    // Step 4: Execute KillPort.
    let kill_val = match session
        .send(
            Command::KillPort {
                plan_id,
                confirm_nonce: plan.confirm_nonce,
            },
            Some(key),
        )
        .await
    {
        Ok(v) => v,
        Err(err) => return emit_ports_client_error(json, &err),
    };

    let Ok(resp) = serde_json::from_value::<KillPortResponse>(kill_val) else {
        emit_cli_error_value(
            json,
            ErrorCode::ErrInternal,
            "failed to decode KillPortResponse",
        );
        return 1;
    };

    emit_kill_port_success(&resp, json)
}

fn emit_multi_owner_group_fallback(
    json: bool,
    api: &mcp_pulse_ipc::errors::ApiError,
    group: &DevPortGroupDto,
) -> i32 {
    if json {
        println!(
            "{}",
            serde_json::json!({
                "error": "ERR_PORT_MULTI_OWNER",
                "code": "ERR_PORT_MULTI_OWNER",
                "message": api.message,
                "group": group,
            })
        );
    } else {
        eprintln!("ERR_PORT_MULTI_OWNER: {}", api.message);
        for sock in &group.sockets {
            for owner in &sock.owners {
                println!(
                    "  owner {}:{} ({}, bind={}:{}, protection={:?})",
                    owner.pid,
                    owner.start_abstime,
                    owner.exe_basename,
                    sock.bind_addr,
                    group.port,
                    owner.protection
                );
            }
        }
    }
    3
}

fn emit_kill_port_success(resp: &KillPortResponse, json: bool) -> i32 {
    if json {
        println!(
            "{}",
            serde_json::to_value(resp).unwrap_or(serde_json::Value::Null)
        );
    } else {
        print_kill_port_response_human(resp);
    }
    map_kill_port_response_exit_code(resp)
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

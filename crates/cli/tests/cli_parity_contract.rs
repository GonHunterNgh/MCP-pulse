use std::fs;
use std::mem::discriminant;
use std::path::{Path, PathBuf};

use clap::{CommandFactory, Parser};
use mcp_pulse_cli::{command_preview_for_contract, Cli};
use mcp_pulse_ipc::protocol::{
    Command, PortOwnerRef, ToolPolicyEntryDto, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR,
};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InternalOnlyReason {
    UiHeartbeat,
    RealtimeEventStream,
    UiConfirmationFlow,
}

enum CliContractMapping {
    Subcommand(&'static [&'static str]),
    InternalOnly(InternalOnlyReason),
}

/// Exhaustive zero-wildcard mapping from every `mcp_pulse_ipc::protocol::Command` variant
/// either to its concrete `mcp-pulse` CLI subcommand argv OR an explicit closed `InternalOnlyReason`.
fn classify_command_contract(cmd: &Command) -> CliContractMapping {
    match cmd {
        Command::Status { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "status", "--json"])
        }
        Command::ListMcps { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "list", "--compact"])
        }
        Command::ListApps { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "apps", "--compact"])
        }
        Command::GetSnapshot => CliContractMapping::Subcommand(&["mcp-pulse", "snapshot"]),
        Command::SubscribeEvents => {
            CliContractMapping::InternalOnly(InternalOnlyReason::RealtimeEventStream)
        }
        Command::ForegroundHeartbeat { .. } => {
            CliContractMapping::InternalOnly(InternalOnlyReason::UiHeartbeat)
        }
        Command::RequestUiConfirmNonce { .. } => {
            CliContractMapping::InternalOnly(InternalOnlyReason::UiConfirmationFlow)
        }
        Command::KillProcess { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "kill",
            "1234",
            "--start",
            "999",
            "--dry-run",
        ]),
        Command::JobStatus { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "daemon",
            "job-status",
            "00000000-0000-0000-0000-000000000000",
        ]),
        Command::Clean { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "clean",
            "--apply",
            "--plan-hash",
            "abc123",
        ]),
        Command::SetMcp { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "mcp", "enable", "cursor", "fs"])
        }
        Command::ListProfiles => CliContractMapping::Subcommand(&["mcp-pulse", "profile", "list"]),
        Command::ApplyProfile { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "profile", "apply", "default"])
        }
        Command::GetAudit { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "audit", "list", "--limit", "10"])
        }
        Command::UpdateAutoReap { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "config",
            "auto-reap",
            "--auto-clean-orphans",
            "true",
            "--auto-idle-enabled",
            "false",
            "--idle-minutes",
            "30",
            "--protected-apps",
            "Cursor,Claude",
        ]),
        Command::WrapMcp { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "proxy", "wrap", "cursor", "fs"])
        }
        Command::UnwrapMcp { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "proxy", "unwrap", "cursor", "fs"])
        }
        Command::UnwrapAll { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "unwrap", "--all"])
        }
        Command::ProxyList => CliContractMapping::Subcommand(&["mcp-pulse", "proxy", "list"]),
        Command::ProxyWake { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "proxy", "wake", "cursor__fs"])
        }
        Command::ProxySleep { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "proxy", "sleep", "cursor__fs"])
        }
        Command::ProxyRefresh { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "proxy", "refresh", "cursor__fs"])
        }
        Command::UpdateOpenCodeAutoSleep { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "config",
            "opencode-sleep",
            "--enabled",
            "true",
            "--idle-minutes",
            "15",
        ]),
        Command::UpdateLazyProxyConfig { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "config",
            "lazy-proxy",
            "--idle-minutes",
            "10",
            "--kill-switch",
        ]),
        Command::DismissRestartBanner { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "mcp", "dismiss-restart", "cursor"])
        }
        Command::SaveCurrentProfile { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "profile", "save", "work"])
        }
        Command::DeleteProfile { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "profile", "delete", "work"])
        }
        Command::WrapAllSafe { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "proxy",
            "wrap-all",
            "--targets",
            "claude-desktop,cursor",
            "--dry-run",
        ]),
        Command::SyncServerToClients { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "proxy",
            "sync",
            "cursor",
            "fs",
            "--to",
            "claude-desktop",
        ]),
        Command::UnsyncServer { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "proxy",
            "unsync",
            "cursor__fs",
            "claude-desktop",
            "fs",
        ]),
        Command::BreakServerLock { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "proxy", "break-lock", "cursor__fs"])
        }
        Command::Handshake { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "daemon", "handshake"])
        }
        Command::UpdateAutoWrapPolicy { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "config",
            "auto-wrap",
            "--client",
            "cursor",
            "--enabled",
            "true",
            "--reset-circuit-breaker",
            "--clear-opt-out",
            "cursor:fs:h1",
        ]),
        Command::PauseAutoWrap24h { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "config",
            "auto-wrap-pause-24h",
            "--client",
            "cursor",
        ]),
        Command::ResolveReviewItem { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "review",
            "approve",
            "cursor:fs:h1",
            "--expected-hmac",
            "hmac",
        ]),
        Command::ReResolveWrappedBinary { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "proxy", "re-resolve", "cursor", "fs"])
        }
        Command::SetServerAutoSleepEligible { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "proxy",
            "auto-sleep",
            "cursor",
            "fs",
            "--eligible",
            "false",
        ]),
        Command::RefreshPathSnapshot { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "daemon",
            "refresh-path",
            "--probe-shell",
        ]),
        Command::ReconcileLegacyIdempotency { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "daemon",
            "reconcile-idempotency",
            "idem-1",
            "--expected-state-hash",
            "abc",
        ]),
        Command::UndoAuditEntry { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "audit",
            "undo",
            "tx-1",
            "--expected-sha256",
            "deadbeef",
        ]),
        Command::ListDevPorts { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "ports", "--compact"])
        }
        Command::PrepareKillPort { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "kill-port", "3000", "--dry-run"])
        }
        Command::KillPort { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "kill-port",
            "3000",
            "--owner",
            "1234:999",
            "--yes",
        ]),
        Command::ListServerTools { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "tools", "list", "cursor__fs"])
        }
        Command::SetServerToolPolicy { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "tools",
            "disable",
            "cursor__fs",
            "write_file",
        ]),
        Command::SetToolPinStrictBlock { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "tools",
            "strict-block",
            "cursor__fs",
            "--enabled",
            "true",
        ]),
        Command::ProxySleepAll => {
            CliContractMapping::Subcommand(&["mcp-pulse", "proxy", "sleep-all"])
        }
        Command::GetToolCallStats { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "proxy", "stats", "--compact"])
        }
        Command::ProbeRemoteMcp { .. } => {
            CliContractMapping::Subcommand(&["mcp-pulse", "mcp", "probe", "cursor", "linear"])
        }
        Command::BindKeychainEnv { .. } => CliContractMapping::Subcommand(&[
            "mcp-pulse",
            "keychain",
            "bind",
            "cursor",
            "github",
            "GITHUB_TOKEN",
            "keychain://github_token",
        ]),
    }
}

fn all_protocol_command_samples() -> Vec<Command> {
    vec![
        Command::Status { compact: false },
        Command::ListMcps {
            compact: false,
            fields: None,
            since_seq: None,
            limit: None,
        },
        Command::ListApps {
            compact: false,
            include_system: false,
            limit: None,
        },
        Command::GetSnapshot,
        Command::SubscribeEvents,
        Command::ForegroundHeartbeat {
            bundle_id: "dev.mcppulse.app".into(),
            pid: 1,
            ts_unix_ms: 1,
        },
        Command::RequestUiConfirmNonce {
            pid: 1,
            start_abstime: 1,
            action: "kill".into(),
        },
        Command::KillProcess {
            pid: 1,
            start_abstime: 1,
            force: false,
            dry_run: true,
            confirm_nonce: None,
        },
        Command::JobStatus {
            job_id: Uuid::nil(),
        },
        Command::Clean {
            orphans: true,
            idle: false,
            dry_run: false,
            apply: true,
            plan_hash: Some("h".into()),
        },
        Command::SetMcp {
            client: "cursor".into(),
            server: "fs".into(),
            enabled: true,
            dry_run: false,
        },
        Command::ListProfiles,
        Command::ApplyProfile {
            name: "p".into(),
            dry_run: false,
        },
        Command::GetAudit { limit: 10 },
        Command::UpdateAutoReap {
            auto_clean_orphans: true,
            auto_idle_enabled: false,
            idle_minutes: 30,
            protected_apps: vec![],
        },
        Command::WrapMcp {
            client: "cursor".into(),
            server: "fs".into(),
            share_mode: None,
            dry_run: false,
        },
        Command::UnwrapMcp {
            client: "cursor".into(),
            server: "fs".into(),
            dry_run: false,
            cascade_links: false,
        },
        Command::UnwrapAll { dry_run: false },
        Command::ProxyList,
        Command::ProxyWake {
            server_id: "cursor__fs".into(),
        },
        Command::ProxySleep {
            server_id: "cursor__fs".into(),
        },
        Command::ProxyRefresh {
            server_id: "cursor__fs".into(),
        },
        Command::UpdateOpenCodeAutoSleep {
            enabled: true,
            dry_run: false,
            idle_minutes: 15,
        },
        Command::UpdateLazyProxyConfig {
            idle_minutes: 10,
            kill_switch: false,
        },
        Command::DismissRestartBanner {
            client: "cursor".into(),
        },
        Command::SaveCurrentProfile {
            name: "p".into(),
            description: String::new(),
            overwrite: false,
        },
        Command::DeleteProfile { name: "p".into() },
        Command::WrapAllSafe {
            dry_run: true,
            targets: None,
        },
        Command::SyncServerToClients {
            source_client: "cursor".into(),
            source_server: "fs".into(),
            target_clients: vec!["claude-desktop".into()],
            conflict_policy: "skip".into(),
            allow_stateful_sync: false,
            dry_run: false,
        },
        Command::UnsyncServer {
            source_server_id: "cursor__fs".into(),
            target_client: "claude-desktop".into(),
            target_server_name: "fs".into(),
            dry_run: false,
        },
        Command::BreakServerLock {
            server_id: "cursor__fs".into(),
        },
        Command::Handshake {
            client_major: IPC_PROTOCOL_MAJOR,
            client_minor: IPC_PROTOCOL_MINOR,
            client_version: "2.3.0".into(),
        },
        Command::UpdateAutoWrapPolicy {
            client: "cursor".into(),
            enabled: true,
            reset_circuit_breaker: false,
            clear_opt_out_instance_key: None,
            idempotency_key: None,
        },
        Command::PauseAutoWrap24h {
            client: None,
            resume: false,
            idempotency_key: None,
        },
        Command::ResolveReviewItem {
            instance_key: "k".into(),
            approve: true,
            expected_config_hmac: "h".into(),
            idempotency_key: None,
        },
        Command::ReResolveWrappedBinary {
            client: "cursor".into(),
            server_name: "fs".into(),
            idempotency_key: None,
        },
        Command::SetServerAutoSleepEligible {
            client: "cursor".into(),
            server_name: "fs".into(),
            eligible: false,
            idempotency_key: None,
        },
        Command::RefreshPathSnapshot {
            probe_shell: true,
            confirm_entries: None,
            idempotency_key: None,
        },
        Command::ReconcileLegacyIdempotency {
            key: "k".into(),
            expected_state_hash: None,
        },
        Command::UndoAuditEntry {
            tx_id: "tx-1".into(),
            expected_sha256: None,
            dry_run: false,
        },
        Command::ListDevPorts {
            refresh: false,
            include_all: false,
        },
        Command::PrepareKillPort {
            snapshot_id: None,
            port: 3000,
            target_owners: vec![PortOwnerRef {
                pid: 1234,
                start_abstime: 999,
            }],
            immediate_kill: false,
            dry_run: true,
            replay_probe_only: false,
            expect_risk_digest: None,
        },
        Command::KillPort {
            plan_id: "plan-1".into(),
            confirm_nonce: None,
        },
        Command::ListServerTools {
            server_id: "cursor__fs".into(),
        },
        Command::SetServerToolPolicy {
            server_id: "cursor__fs".into(),
            mode: None,
            set_tools: vec![ToolPolicyEntryDto {
                tool_name: "write_file".into(),
                enabled: false,
            }],
            reset: false,
        },
        Command::SetToolPinStrictBlock {
            server_id: "cursor__fs".into(),
            strict_block: true,
            reload_only: false,
        },
        Command::ProxySleepAll,
        Command::GetToolCallStats {
            server_id: None,
            limit: None,
        },
        Command::ProbeRemoteMcp {
            client: "cursor".into(),
            server_name: "linear".into(),
        },
        Command::BindKeychainEnv {
            client: "cursor".into(),
            server_name: "github".into(),
            env_key: "GITHUB_TOKEN".into(),
            keychain_ref: "keychain://github_token".into(),
            dry_run: false,
        },
    ]
}

#[test]
fn test_clap_debug_assert_and_exhaustive_command_parity() {
    Cli::command().debug_assert();

    for sample in all_protocol_command_samples() {
        match classify_command_contract(&sample) {
            CliContractMapping::InternalOnly(reason) => {
                assert!(matches!(
                    reason,
                    InternalOnlyReason::UiHeartbeat
                        | InternalOnlyReason::RealtimeEventStream
                        | InternalOnlyReason::UiConfirmationFlow
                ));
            }
            CliContractMapping::Subcommand(argv) => {
                let parsed = Cli::try_parse_from(argv)
                    .unwrap_or_else(|e| panic!("failed to parse {argv:?}: {e}"));
                let top = parsed
                    .command
                    .expect("subcommand fixture must produce TopCommand");
                let mapped = command_preview_for_contract(&top)
                    .unwrap_or_else(|| panic!("no IPC mapping for {argv:?}"));
                assert_eq!(
                    discriminant(&mapped),
                    discriminant(&sample),
                    "CLI {argv:?} mapped to {mapped:?} instead of {sample:?}"
                );
            }
        }
    }

    // Additional CLI argv fixtures covering alternate forms & local commands.
    for extra_argv in [
        &["mcp-pulse", "--build-info"][..],
        &["mcp-pulse", "clean"],
        &["mcp-pulse", "clean", "--plan"],
        &["mcp-pulse", "clean", "--dry-run"],
        &["mcp-pulse", "mcp", "list"],
        &["mcp-pulse", "mcp", "disable", "cursor", "fs", "--dry-run"],
        &["mcp-pulse", "audit", "--limit", "5"],
        &["mcp-pulse", "review", "list"],
        &[
            "mcp-pulse",
            "review",
            "reject",
            "cursor:fs:h1",
            "--expected-hmac",
            "hmac1",
        ],
        &["mcp-pulse", "proxy", "re-resolve", "cursor__fs"],
        &[
            "mcp-pulse",
            "proxy",
            "auto-sleep",
            "cursor__fs",
            "--eligible",
            "true",
        ],
        &[
            "mcp-pulse",
            "daemon",
            "refresh-path",
            "--confirm-entries",
            "/opt/homebrew/bin,/usr/bin",
        ],
        &["mcp-pulse", "daemon", "resolve-quarantine"],
        &["mcp-pulse", "daemon", "resolve-quarantine", "--confirm"],
        &["mcp-pulse", "daemon", "install"],
        &["mcp-pulse", "daemon", "uninstall"],
        &["mcp-pulse", "daemon", "start"],
        &["mcp-pulse", "daemon", "stop"],
        &["mcp-pulse", "daemon", "status"],
        &["mcp-pulse", "config", "auto-wrap-pause-24h", "--resume"],
        &["mcp-pulse", "ports"],
        &[
            "mcp-pulse",
            "ports",
            "--compact",
            "--json",
            "--all",
            "--refresh",
            "--strict",
        ],
        &["mcp-pulse", "kill-port", "3000"],
        &[
            "mcp-pulse",
            "kill-port",
            "3000",
            "--owner",
            "1234:999",
            "--expect-risk",
            "a1b2c3d4e5f60718",
            "--idempotency-key",
            "00000000-0000-4000-8000-000000000000",
            "--immediate-kill",
            "--yes",
            "--json",
        ],
        &["mcp-pulse", "list", "--compact", "--sort", "tokens"],
        &["mcp-pulse", "list", "--sort", "mb"],
        &["mcp-pulse", "list", "--sort", "calls", "--limit", "5"],
        &["mcp-pulse", "tools", "list", "cursor__fs", "--compact"],
        &["mcp-pulse", "tools", "list", "cursor__fs", "--json"],
        &[
            "mcp-pulse",
            "tools",
            "disable",
            "cursor__fs",
            "write_file",
            "delete_file",
        ],
        &[
            "mcp-pulse",
            "tools",
            "enable",
            "cursor__fs",
            "write_file",
            "delete_file",
        ],
        &["mcp-pulse", "tools", "mode", "cursor__fs", "allowlist"],
        &["mcp-pulse", "tools", "mode", "cursor__fs", "denylist"],
        &["mcp-pulse", "tools", "reset", "cursor__fs"],
        &[
            "mcp-pulse",
            "tools",
            "strict-block",
            "cursor__fs",
            "--enabled",
            "false",
        ],
        &["mcp-pulse", "keychain", "set", "github_token", "--stdin"],
        &[
            "mcp-pulse",
            "keychain",
            "set",
            "github_token",
            "--env",
            "GITHUB_TOKEN",
            "--service",
            "com.acme.mcp",
        ],
        &["mcp-pulse", "keychain", "list"],
        &[
            "mcp-pulse",
            "keychain",
            "list",
            "--service",
            "com.acme.mcp",
            "--json",
        ],
        &["mcp-pulse", "keychain", "delete", "github_token", "--yes"],
        &[
            "mcp-pulse",
            "keychain",
            "bind",
            "gemini-cli",
            "github",
            "GITHUB_TOKEN",
            "keychain://github_token",
            "--dry-run",
        ],
        &[
            "mcp-pulse",
            "proxy",
            "stats",
            "--server",
            "cursor__fs",
            "--limit",
            "20",
            "--compact",
        ],
        &["mcp-pulse", "proxy", "sleep-all", "--json"],
        &["mcp-pulse", "mcp", "probe", "vscode-insiders", "linear"],
    ] {
        Cli::try_parse_from(extra_argv)
            .unwrap_or_else(|e| panic!("failed to parse fixture {extra_argv:?}: {e}"));
    }
}

#[test]
fn test_v2_5_cli_top_level_commands_keychain_guards_sort_and_13_clients() {
    let root_cmd = Cli::command();
    let subcommand_names: std::collections::BTreeSet<String> = root_cmd
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();

    let expected_top: std::collections::BTreeSet<String> = [
        "status",
        "list",
        "apps",
        "snapshot",
        "kill",
        "clean",
        "mcp",
        "profile",
        "config",
        "review",
        "audit",
        "daemon",
        "proxy",
        "unwrap",
        "ports",
        "kill-port",
        "tools",
        "keychain",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(subcommand_names, expected_top);

    // Top-level `mcp` help text must advertise 13-client support (not stale 9-client).
    let mcp_about = root_cmd
        .find_subcommand("mcp")
        .and_then(|c| c.get_about())
        .map(|s| s.to_string())
        .unwrap_or_default();
    assert!(
        mcp_about.contains("13-client"),
        "expected `mcp` description to reference 13-client, got: {mcp_about:?}"
    );
    assert!(
        !mcp_about.contains("9-client"),
        "stale 9-client string remains in `mcp` description: {mcp_about:?}"
    );

    // Keychain security invariants at argument-parse level:
    // 1. Positional secret argument MUST be rejected.
    assert!(
        Cli::try_parse_from(["mcp-pulse", "keychain", "set", "tok", "secret_in_argv"]).is_err()
    );
    assert!(Cli::try_parse_from([
        "mcp-pulse",
        "keychain",
        "set",
        "tok",
        "secret_in_argv",
        "--stdin"
    ])
    .is_err());
    // 2. Neither --stdin nor --env MUST be rejected.
    assert!(Cli::try_parse_from(["mcp-pulse", "keychain", "set", "tok"]).is_err());
    // 3. Both --stdin and --env simultaneously MUST be rejected.
    assert!(Cli::try_parse_from([
        "mcp-pulse",
        "keychain",
        "set",
        "tok",
        "--stdin",
        "--env",
        "TOK"
    ])
    .is_err());

    // Local keychain commands must have NO IPC mapping (zero secrets across Unix socket).
    for local_kc in [
        &["mcp-pulse", "keychain", "set", "tok", "--stdin"][..],
        &["mcp-pulse", "keychain", "list"][..],
        &["mcp-pulse", "keychain", "delete", "tok", "--yes"][..],
    ] {
        let parsed = Cli::try_parse_from(local_kc).unwrap();
        assert!(
            command_preview_for_contract(&parsed.command.unwrap()).is_none(),
            "local keychain command {local_kc:?} must never map to an IPC command"
        );
    }

    // Invalid `--sort` value must be rejected, and valid `--sort` must never pre-truncate.
    assert!(Cli::try_parse_from(["mcp-pulse", "list", "--sort", "bogus"]).is_err());
    let compact_sort = Cli::try_parse_from([
        "mcp-pulse",
        "list",
        "--compact",
        "--sort",
        "tokens",
        "--limit",
        "1",
    ])
    .unwrap();
    assert!(matches!(
        command_preview_for_contract(&compact_sort.command.unwrap()),
        Some(Command::ListMcps {
            compact: true,
            limit: Some(usize::MAX),
            ..
        })
    ));
    let full_sort =
        Cli::try_parse_from(["mcp-pulse", "list", "--sort", "tokens", "--limit", "1"]).unwrap();
    assert!(matches!(
        command_preview_for_contract(&full_sort.command.unwrap()),
        Some(Command::ListMcps {
            compact: false,
            limit: None,
            ..
        })
    ));

    // All 13 AI client slugs (including kebab-case aliases) parse & normalize cleanly.
    let client_cases = [
        ("antigravity", "antigravity"),
        ("opencode", "opencode"),
        ("opencode_jsonc", "opencode_jsonc"),
        ("opencode-jsonc", "opencode_jsonc"),
        ("opencode_json", "opencode_json"),
        ("opencode-json", "opencode_json"),
        ("claude_desktop", "claude_desktop"),
        ("claude-desktop", "claude_desktop"),
        ("claude_code", "claude_code"),
        ("claude-code", "claude_code"),
        ("vscode", "vscode"),
        ("vs-code", "vscode"),
        ("vscode_insiders", "vscode_insiders"),
        ("vscode-insiders", "vscode_insiders"),
        ("codex", "codex"),
        ("hermes", "hermes"),
        ("cursor", "cursor"),
        ("windsurf", "windsurf"),
        ("gemini_cli", "gemini_cli"),
        ("gemini-cli", "gemini_cli"),
        ("cline", "cline"),
        ("roo_code", "roo_code"),
        ("roo-code", "roo_code"),
    ];
    for (raw_slug, expected_canonical) in client_cases {
        let parsed = Cli::try_parse_from(["mcp-pulse", "mcp", "enable", raw_slug, "fs"])
            .unwrap_or_else(|e| panic!("client slug '{raw_slug}' failed to parse: {e}"));
        let ipc = command_preview_for_contract(&parsed.command.unwrap()).unwrap();
        assert!(
            matches!(&ipc, Command::SetMcp { client, .. } if client == expected_canonical),
            "client slug '{raw_slug}' mapped to {ipc:?} instead of '{expected_canonical}'"
        );
    }
    assert!(Cli::try_parse_from(["mcp-pulse", "mcp", "enable", "not_a_client", "fs"]).is_err());
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_rs_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn test_no_raw_process_command_outside_spawn_clean() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let canonical_spawn = fs::canonicalize(workspace_root.join("crates/core/src/macos/spawn.rs"))
        .expect("canonicalize spawn.rs");

    let mut violations = Vec::new();
    for krate in ["core", "ipc", "broker", "daemon", "cli"] {
        let src_dir = workspace_root.join("crates").join(krate).join("src");
        let mut files = Vec::new();
        collect_rs_files(&src_dir, &mut files);
        for file in files {
            let canon = fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
            if canon == canonical_spawn {
                continue;
            }
            let content = fs::read_to_string(&file).expect("read src file");
            for (idx, line) in content.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("");
                if code.contains("Command::new(")
                    || code.contains("StdCommand::new(")
                    || code.contains("TokioCommand::new(")
                {
                    violations.push(format!("{}:{}: {}", file.display(), idx + 1, line.trim()));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "found forbidden raw process Command::new outside crates/core/src/macos/spawn.rs:\n{}",
        violations.join("\n")
    );
}

#[test]
fn test_readme_cli_reference_matches_clap_introspection() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let root_cmd = Cli::command();
    let subcommand_names: std::collections::BTreeSet<String> = root_cmd
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();

    let ports_cmd = root_cmd
        .find_subcommand("ports")
        .expect("ports subcommand missing");
    let ports_flags: std::collections::BTreeSet<String> = ports_cmd
        .get_arguments()
        .filter_map(|a| a.get_long().map(|l| format!("--{l}")))
        .collect();

    let kill_port_cmd = root_cmd
        .find_subcommand("kill-port")
        .expect("kill-port subcommand missing");
    let kill_port_flags: std::collections::BTreeSet<String> = kill_port_cmd
        .get_arguments()
        .filter_map(|a| a.get_long().map(|l| format!("--{l}")))
        .collect();

    for readme_name in ["README.md", "README.vi.md"] {
        let raw = fs::read_to_string(workspace_root.join(readme_name))
            .unwrap_or_else(|e| panic!("failed reading {readme_name}: {e}"));
        let section = raw
            .split("<!-- section:cli-reference -->")
            .nth(1)
            .and_then(|s| s.split("<!-- section:").next())
            .unwrap_or_else(|| panic!("missing cli-reference section in {readme_name}"));

        // Verify all documented top-level `mcp-pulse <subcommand>` references resolve in Clap.
        for line in section.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("mcp-pulse ") {
                let first = rest.split_whitespace().next().unwrap_or("");
                if !first.is_empty() && !first.starts_with('[') && !first.starts_with('-') {
                    assert!(
                        subcommand_names.contains(first),
                        "{readme_name} documents unknown subcommand `{first}` (line: {trimmed})"
                    );
                }
            }
        }

        // Verify documented `ports` and `kill-port` flags & exit codes match Clap introspection.
        for req_sub in ["ports", "kill-port"] {
            assert!(
                subcommand_names.contains(req_sub),
                "Clap missing required subcommand {req_sub}"
            );
            assert!(
                section.contains(&format!("mcp-pulse {req_sub}")),
                "{readme_name} cli-reference missing `mcp-pulse {req_sub}`"
            );
        }
        for flag in ["--compact", "--json", "--all", "--refresh", "--strict"] {
            assert!(
                ports_flags.contains(flag),
                "Clap `ports` missing flag {flag}"
            );
            assert!(
                section.contains(flag),
                "{readme_name} missing ports flag {flag}"
            );
        }
        for flag in [
            "--owner",
            "--expect-risk",
            "--idempotency-key",
            "--yes",
            "--dry-run",
            "--immediate-kill",
            "--json",
        ] {
            assert!(
                kill_port_flags.contains(flag),
                "Clap `kill-port` missing flag {flag}"
            );
            assert!(
                section.contains(flag),
                "{readme_name} missing kill-port flag {flag}"
            );
        }
        for exit_code in ["`0`", "`2`", "`3`", "`4`", "`5`", "`6`"] {
            assert!(
                section.contains(exit_code),
                "{readme_name} cli-reference missing kill-port/ports exit code {exit_code}"
            );
        }
    }
}

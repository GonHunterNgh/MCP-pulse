use std::fs;
use std::mem::discriminant;
use std::path::{Path, PathBuf};

use clap::{CommandFactory, Parser};
use mcp_pulse_cli::{command_preview_for_contract, Cli};
use mcp_pulse_ipc::protocol::{Command, IPC_PROTOCOL_MAJOR, IPC_PROTOCOL_MINOR};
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
    ] {
        Cli::try_parse_from(extra_argv)
            .unwrap_or_else(|e| panic!("failed to parse fixture {extra_argv:?}: {e}"));
    }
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

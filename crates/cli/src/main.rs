mod client;
mod launchd;
mod proxy_stub;

use std::process;
use std::time::{Duration, Instant};

use clap::{Parser, Subcommand};
use mcp_pulse_ipc::protocol::{Command, KillJobAccepted, KillJobResult, KillJobState};
use uuid::Uuid;

use client::{resolve_home, CliClientError, DaemonSession};

#[derive(Parser)]
#[command(
    name = "mcp-pulse",
    version,
    about = "Ultra-low-token socket-only CLI for mcp-pulsed"
)]
struct Cli {
    #[command(subcommand)]
    command: TopCommand,
}

#[derive(Subcommand)]
enum TopCommand {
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
    /// Clean eligible orphan/idle/duplicate MCPs
    Clean {
        #[arg(long)]
        orphans: bool,
        #[arg(long)]
        idle: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Inspect or toggle 7-client MCP configurations via WAL
    Mcp {
        #[command(subcommand)]
        action: McpSubcommand,
    },
    /// List or apply MCP profiles
    Profile {
        #[command(subcommand)]
        action: ProfileSubcommand,
    },
    /// Read redacted audit log entries
    Audit {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Manage mcp-pulsed LaunchAgent lifecycle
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

#[derive(Subcommand)]
enum McpSubcommand {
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
}

#[derive(Subcommand)]
enum ProfileSubcommand {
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

#[derive(Subcommand)]
enum DaemonSubcommand {
    Install,
    Uninstall,
    Start,
    Stop,
    Status,
}

#[derive(Subcommand)]
enum ProxySubcommand {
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
}

fn main() {
    let cli = Cli::parse();
    let home = match resolve_home() {
        Ok(h) => h,
        Err(err) => {
            println!("{}", err.to_json_value());
            process::exit(1);
        }
    };

    // Zero-Tokio fast path: stdio proxy stub NEVER starts a Tokio runtime.
    if let TopCommand::Proxy {
        action: None,
        server_id,
        client,
    } = &cli.command
    {
        let (Some(sid), Some(host)) = (server_id.as_deref(), client.as_deref()) else {
            eprintln!(
                "mcp-pulse proxy requires `--server-id <id> --client <host>` or a proxy subcommand"
            );
            process::exit(2);
        };
        process::exit(proxy_stub::run_proxy_stub(&home, sid, host));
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
            process::exit(1);
        }
    };
    rt.block_on(async_main(home, cli.command));
}

async fn async_main(home: std::path::PathBuf, command: TopCommand) {
    if let TopCommand::Daemon { action } = command {
        let res = match action {
            DaemonSubcommand::Install => launchd::install(&home),
            DaemonSubcommand::Uninstall => launchd::uninstall(&home),
            DaemonSubcommand::Start => launchd::start(),
            DaemonSubcommand::Stop => launchd::stop(),
            DaemonSubcommand::Status => Ok(launchd::status(&home)),
        };
        match res {
            Ok(v) => {
                println!("{v}");
                return;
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
                process::exit(1);
            }
        }
    }

    let mut session = match DaemonSession::connect_or_kickstart(&home).await {
        Ok(s) => s,
        Err(err) => {
            println!("{}", err.to_json_value());
            process::exit(1);
        }
    };

    let result = dispatch(&mut session, command).await;
    match result {
        Ok(val) => {
            println!("{val}");
        }
        Err(err) => {
            println!("{}", err.to_json_value());
            process::exit(1);
        }
    }
}

async fn dispatch(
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
            dry_run,
            idempotency_key,
        } => {
            let eff_orphans = if !orphans && !idle { true } else { orphans };
            let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
            session
                .send(
                    Command::Clean {
                        orphans: eff_orphans,
                        idle,
                        dry_run,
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
        TopCommand::Audit { limit } => session.send(Command::GetAudit { limit }, None).await,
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
                idempotency_key,
            } => {
                let key = (!dry_run).then(|| idempotency_key.unwrap_or_else(new_idem_key));
                session
                    .send(
                        Command::WrapAllSafe {
                            dry_run,
                            targets: None,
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
        },
        TopCommand::Proxy { action: None, .. } | TopCommand::Daemon { .. } => {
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

fn new_idem_key() -> String {
    Uuid::new_v4().to_string()
}

use std::path::PathBuf;
use std::process;

use mcp_pulse_broker::control::{probe_open_pipe_fd, read_ctl_token_from_fd, CtlToken};
use mcp_pulse_broker::{run_broker, BrokerConfig, BrokerError};
use mcp_pulse_core::macos::code_sign::build_info_json;

struct CliArgs {
    home: Option<PathBuf>,
    allow_stubs: Vec<PathBuf>,
    ctl_token_fd: Option<i32>,
    daemon_pid: Option<u32>,
    daemon_start_abstime: Option<u64>,
    path_snapshot: Option<String>,
}

fn parse_args() -> Result<CliArgs, String> {
    let mut home: Option<PathBuf> = None;
    let mut allow_stubs: Vec<PathBuf> = Vec::new();
    let mut ctl_token_fd: Option<i32> = None;
    let mut daemon_pid: Option<u32> = None;
    let mut daemon_start_abstime: Option<u64> = None;
    let mut path_snapshot: Option<String> = None;
    let mut args = std::env::args().skip(1);

    while let Some(arg) = args.next() {
        if arg == "--home" {
            home = args.next().map(PathBuf::from);
        } else if let Some(rest) = arg.strip_prefix("--home=") {
            home = Some(PathBuf::from(rest));
        } else if arg == "--allow-stub-exe" {
            if let Some(p) = args.next() {
                allow_stubs.push(PathBuf::from(p));
            }
        } else if let Some(rest) = arg.strip_prefix("--allow-stub-exe=") {
            allow_stubs.push(PathBuf::from(rest));
        } else if arg == "--ctl-token-fd" {
            let val = args
                .next()
                .ok_or_else(|| "missing value for --ctl-token-fd".to_string())?;
            ctl_token_fd = Some(
                val.parse::<i32>()
                    .map_err(|_| format!("invalid --ctl-token-fd value: {val}"))?,
            );
        } else if let Some(rest) = arg.strip_prefix("--ctl-token-fd=") {
            ctl_token_fd = Some(
                rest.parse::<i32>()
                    .map_err(|_| format!("invalid --ctl-token-fd value: {rest}"))?,
            );
        } else if arg == "--daemon-pid" {
            let val = args
                .next()
                .ok_or_else(|| "missing value for --daemon-pid".to_string())?;
            daemon_pid = Some(
                val.parse::<u32>()
                    .map_err(|_| format!("invalid --daemon-pid value: {val}"))?,
            );
        } else if let Some(rest) = arg.strip_prefix("--daemon-pid=") {
            daemon_pid = Some(
                rest.parse::<u32>()
                    .map_err(|_| format!("invalid --daemon-pid value: {rest}"))?,
            );
        } else if arg == "--daemon-start-abstime" {
            let val = args
                .next()
                .ok_or_else(|| "missing value for --daemon-start-abstime".to_string())?;
            daemon_start_abstime = Some(
                val.parse::<u64>()
                    .map_err(|_| format!("invalid --daemon-start-abstime value: {val}"))?,
            );
        } else if let Some(rest) = arg.strip_prefix("--daemon-start-abstime=") {
            daemon_start_abstime = Some(
                rest.parse::<u64>()
                    .map_err(|_| format!("invalid --daemon-start-abstime value: {rest}"))?,
            );
        } else if arg == "--path-snapshot" {
            path_snapshot = Some(
                args.next()
                    .ok_or_else(|| "missing value for --path-snapshot".to_string())?,
            );
        } else if let Some(rest) = arg.strip_prefix("--path-snapshot=") {
            path_snapshot = Some(rest.to_string());
        }
    }

    if home.is_none() {
        home = std::env::var_os("MCP_PULSE_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            });
    }

    Ok(CliArgs {
        home,
        allow_stubs,
        ctl_token_fd,
        daemon_pid,
        daemon_start_abstime,
        path_snapshot,
    })
}

fn load_boot_ctl_token(cli: &CliArgs) -> Result<Option<CtlToken>, String> {
    if let Some(fd) = cli.ctl_token_fd {
        return read_ctl_token_from_fd(fd)
            .map(Some)
            .map_err(|e| format!("failed reading 32-byte ctl_token from FD {fd}: {e}"));
    }

    if cli.daemon_pid.is_some() || cfg!(feature = "release-codesign") {
        return read_ctl_token_from_fd(3)
            .map(Some)
            .map_err(|e| format!("failed reading 32-byte ctl_token from FD 3: {e}"));
    }

    if probe_open_pipe_fd(3) {
        return read_ctl_token_from_fd(3)
            .map(Some)
            .map_err(|e| format!("failed reading 32-byte ctl_token from FD 3: {e}"));
    }

    Ok(None)
}

#[tokio::main]
async fn main() {
    if std::env::args().skip(1).any(|a| a == "--build-info") {
        println!("{}", build_info_json("broker"));
        return;
    }

    if std::env::args()
        .skip(1)
        .any(|a| a == "--version" || a == "-V")
    {
        println!("mcp-pulse-broker {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let cli = match parse_args() {
        Ok(c) => c,
        Err(msg) => {
            eprintln!(
                r#"{{"error":"INVALID_ARGS","message":{}}}"#,
                serde_json::json!(msg)
            );
            process::exit(1);
        }
    };

    let ctl_token = match load_boot_ctl_token(&cli) {
        Ok(tok) => tok,
        Err(msg) => {
            eprintln!(
                r#"{{"error":"CTL_TOKEN_FAILED","message":{}}}"#,
                serde_json::json!(msg)
            );
            process::exit(1);
        }
    };

    let Some(home) = cli.home else {
        eprintln!(r#"{{"error":"MISSING_HOME","message":"HOME environment variable is unset"}}"#);
        process::exit(1);
    };

    let mut cfg = BrokerConfig::for_home(home);
    cfg.allowed_stub_exes = cli.allow_stubs;
    cfg.ctl_token = ctl_token;
    cfg.expected_daemon_pid = cli.daemon_pid;
    cfg.expected_daemon_start_abstime = cli.daemon_start_abstime;
    cfg.path_snapshot = cli.path_snapshot;

    let shutdown = async {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    };

    if let Err(err) = run_broker(cfg, shutdown).await {
        match err {
            BrokerError::AlreadyRunning => {
                eprintln!(
                    r#"{{"error":"ALREADY_RUNNING","message":"mcp-pulse-broker is already running"}}"#
                );
                process::exit(2);
            }
            other => {
                eprintln!(
                    r#"{{"error":"BROKER_FAILED","message":{}}}"#,
                    serde_json::json!(other.to_string())
                );
                process::exit(1);
            }
        }
    }
}

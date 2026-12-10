use std::path::PathBuf;
use std::process;

use mcp_pulse_broker::{run_broker, BrokerConfig, BrokerError};

fn parse_args() -> (Option<PathBuf>, Vec<PathBuf>) {
    let mut home: Option<PathBuf> = None;
    let mut allow_stubs: Vec<PathBuf> = Vec::new();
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

    (home, allow_stubs)
}

#[tokio::main]
async fn main() {
    if std::env::args()
        .skip(1)
        .any(|a| a == "--version" || a == "-V")
    {
        println!("mcp-pulse-broker {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let (Some(home), allow_stubs) = parse_args() else {
        eprintln!(r#"{{"error":"MISSING_HOME","message":"HOME environment variable is unset"}}"#);
        process::exit(1);
    };

    let mut cfg = BrokerConfig::for_home(home);
    cfg.allowed_stub_exes = allow_stubs;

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

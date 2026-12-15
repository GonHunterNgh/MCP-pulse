use std::path::PathBuf;
use std::process;

use mcp_pulse_core::macos::code_sign::build_info_json;
use mcp_pulse_daemon::startup::DaemonStartupError;
use mcp_pulse_daemon::{run_daemon, DaemonConfig};

fn resolve_home_arg() -> Option<PathBuf> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--home" {
            return args.next().map(PathBuf::from);
        }
        if let Some(rest) = arg.strip_prefix("--home=") {
            return Some(PathBuf::from(rest));
        }
    }
    std::env::var_os("MCP_PULSE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
}

#[tokio::main]
async fn main() {
    if std::env::args().skip(1).any(|a| a == "--build-info") {
        println!("{}", build_info_json("daemon"));
        return;
    }

    if std::env::args()
        .skip(1)
        .any(|a| a == "--version" || a == "-V")
    {
        println!("mcp-pulsed {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    let Some(home) = resolve_home_arg() else {
        eprintln!(r#"{{"error":"MISSING_HOME","message":"HOME environment variable is unset"}}"#);
        process::exit(1);
    };

    #[allow(unused_mut)]
    let mut config = DaemonConfig::for_home(home);
    #[cfg(not(feature = "release-codesign"))]
    if std::env::var("MCP_PULSE_TEST_INSECURE_PEER").as_deref() == Ok("1") {
        config.strict_peer_auth = false;
    }
    let shutdown = async {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    };

    if let Err(err) = run_daemon(config, shutdown).await {
        match err {
            DaemonStartupError::AlreadyRunning => {
                eprintln!(
                    r#"{{"error":"ALREADY_RUNNING","message":"mcp-pulsed is already running"}}"#
                );
                process::exit(2);
            }
            DaemonStartupError::Quarantined {
                code,
                message,
                quarantine_path,
            } => {
                // Exit 0 on quarantine/schema-too-new so LaunchAgent KeepAlive={SuccessfulExit=false}
                // does NOT enter an infinite crash-loop.
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "error": code,
                        "message": message,
                        "quarantined": true,
                        "quarantine_path": quarantine_path.map(|p| p.display().to_string()),
                    })
                );
                process::exit(0);
            }
            other => {
                eprintln!(
                    r#"{{"error":"STARTUP_FAILED","message":{}}}"#,
                    serde_json::json!(other.to_string())
                );
                process::exit(1);
            }
        }
    }
}

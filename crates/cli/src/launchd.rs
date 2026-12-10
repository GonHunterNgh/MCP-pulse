use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;

use crate::client::{current_uid, resolve_plist_path, resolve_socket_path, LAUNCHD_LABEL};

pub fn render_plist_xml(
    daemon_bin: &Path,
    logs_dir: &Path,
    home_override: Option<&Path>,
) -> String {
    let mut args_xml = format!(
        "        <string>{}</string>\n",
        xml_escape(&daemon_bin.to_string_lossy())
    );
    if let Some(home) = home_override {
        args_xml.push_str("        <string>--home</string>\n");
        args_xml.push_str(&format!(
            "        <string>{}</string>\n",
            xml_escape(&home.to_string_lossy())
        ));
    }

    let out_log = logs_dir.join("launchd.out.log");
    let err_log = logs_dir.join("launchd.err.log");

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCHD_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{args_xml}    </array>
    <key>LimitLoadToSessionType</key>
    <string>Aqua</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ThrottleInterval</key>
    <integer>5</integer>
    <key>StandardOutPath</key>
    <string>{}</string>
    <key>StandardErrorPath</key>
    <string>{}</string>
</dict>
</plist>
"#,
        xml_escape(&out_log.to_string_lossy()),
        xml_escape(&err_log.to_string_lossy())
    )
}

pub fn resolve_daemon_binary(home: &Path) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("mcp-pulsed");
            if sibling.is_file() {
                return sibling;
            }
        }
    }
    home.join(".local/bin/mcp-pulsed")
}

pub fn install(home: &Path) -> Result<serde_json::Value, String> {
    let plist_path = resolve_plist_path(home);
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let logs_dir = home.join(".local/share/mcp-pulse/logs");
    fs::create_dir_all(&logs_dir).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&logs_dir, Permissions::from_mode(0o700));

    let daemon_bin = resolve_daemon_binary(home);
    let custom_home = std::env::var_os("MCP_PULSE_HOME")
        .filter(|v| !v.is_empty())
        .map(|_| home);
    let xml = render_plist_xml(&daemon_bin, &logs_dir, custom_home);
    fs::write(&plist_path, xml.as_bytes()).map_err(|e| e.to_string())?;
    fs::set_permissions(&plist_path, Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;

    let uid = current_uid();
    let domain = format!("gui/{uid}");
    let _ = run_launchctl(&["bootout", &domain, &plist_path.to_string_lossy()]);
    run_launchctl(&["bootstrap", &domain, &plist_path.to_string_lossy()])?;

    Ok(serde_json::json!({
        "installed": true,
        "label": LAUNCHD_LABEL,
        "plist_path": plist_path,
        "daemon_bin": daemon_bin,
    }))
}

pub fn uninstall(home: &Path) -> Result<serde_json::Value, String> {
    let plist_path = resolve_plist_path(home);
    let uid = current_uid();
    let domain = format!("gui/{uid}");
    let _ = run_launchctl(&["bootout", &domain, &plist_path.to_string_lossy()]);
    if plist_path.exists() {
        fs::remove_file(&plist_path).map_err(|e| e.to_string())?;
    }
    Ok(serde_json::json!({
        "uninstalled": true,
        "label": LAUNCHD_LABEL,
    }))
}

pub fn start() -> Result<serde_json::Value, String> {
    let target = format!("gui/{}/{LAUNCHD_LABEL}", current_uid());
    run_launchctl(&["kickstart", "-k", &target])?;
    Ok(serde_json::json!({ "started": true, "label": LAUNCHD_LABEL }))
}

pub fn stop() -> Result<serde_json::Value, String> {
    let target = format!("gui/{}/{LAUNCHD_LABEL}", current_uid());
    run_launchctl(&["kill", "SIGTERM", &target])?;
    Ok(serde_json::json!({ "stopped": true, "label": LAUNCHD_LABEL }))
}

pub fn status(home: &Path) -> serde_json::Value {
    let plist_path = resolve_plist_path(home);
    let socket_path = resolve_socket_path(home);
    let installed = plist_path.exists();
    let socket_alive = std::os::unix::net::UnixStream::connect(&socket_path).is_ok();
    let target = format!("gui/{}/{LAUNCHD_LABEL}", current_uid());
    let launchctl_loaded = StdCommand::new("launchctl")
        .args(["print", &target])
        .output()
        .is_ok_and(|o| o.status.success());

    serde_json::json!({
        "label": LAUNCHD_LABEL,
        "installed": installed,
        "launchd_loaded": launchctl_loaded,
        "socket_alive": socket_alive,
        "plist_path": plist_path,
        "socket_path": socket_path,
    })
}

fn run_launchctl(args: &[&str]) -> Result<(), String> {
    let out = StdCommand::new("launchctl")
        .args(args)
        .output()
        .map_err(|e| format!("failed to execute launchctl: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Err(format!(
            "launchctl {:?} failed: {}",
            args,
            if !stderr.is_empty() { stderr } else { stdout }
        ))
    }
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_render_plist_xml_has_aqua_keepalive_and_throttle() {
        let xml = render_plist_xml(
            Path::new("/Users/test/.local/bin/mcp-pulsed"),
            Path::new("/Users/test/.local/share/mcp-pulse/logs"),
            None,
        );
        assert!(xml.contains("<string>dev.mcppulse.daemon</string>"));
        assert!(xml.contains("<key>LimitLoadToSessionType</key>\n    <string>Aqua</string>"));
        assert!(xml.contains("<key>RunAtLoad</key>\n    <true/>"));
        assert!(xml.contains("<key>SuccessfulExit</key>\n        <false/>"));
        assert!(xml.contains("<key>ThrottleInterval</key>\n    <integer>5</integer>"));
    }
}

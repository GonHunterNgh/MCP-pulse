use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::macos::proc_collect::{ProcessIdentity, RawProcess};
use crate::{CoreError, Result};

pub const UI_CONFIRM_NONCE_TTL_SECS: i64 = 60;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerKind {
    UiSession {
        session_id: Uuid,
        bundle_id: String,
    },
    CliOrAgent {
        peer_pid: u32,
        peer_exe: Option<String>,
    },
    AutoReaper,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmNonce {
    pub nonce: String,
    pub pid: u32,
    pub start_abstime: u64,
    pub action: String,
    pub ui_session_id: Uuid,
    pub issued_at_epoch_secs: i64,
    pub expires_at_epoch_secs: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillTarget {
    pub identity: ProcessIdentity,
    pub comm: String,
    pub args: Vec<String>,
    pub app_name: Option<String>,
    pub bundle_id: Option<String>,
}

impl KillTarget {
    pub fn from_raw(proc: &RawProcess) -> Self {
        Self {
            identity: ProcessIdentity {
                pid: proc.pid,
                ppid: proc.ppid,
                pgid: proc.pgid,
                uid: proc.uid,
                start_abstime: proc.start_abstime,
                exe_path: proc.exe_path.clone(),
                args_sha256: crate::macos::proc_collect::hash_args(&proc.args),
            },
            comm: proc.comm.clone(),
            args: proc.args.clone(),
            app_name: None,
            bundle_id: None,
        }
    }

    pub fn from_identity(
        identity: ProcessIdentity,
        comm: impl Into<String>,
        args: Vec<String>,
    ) -> Self {
        Self {
            identity,
            comm: comm.into(),
            args,
            app_name: None,
            bundle_id: None,
        }
    }

    pub fn with_app_meta(mut self, app_name: Option<String>, bundle_id: Option<String>) -> Self {
        self.app_name = app_name;
        self.bundle_id = bundle_id;
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetProtection {
    /// OS-critical or self processes (`kernel_task`, `launchd`, `WindowServer`, `loginwindow`,
    /// `mcp-pulsed`, `MCPPulse`, pid <= 1, uid == 0): NEVER killable by anyone.
    AbsoluteHardDeny,
    /// Protected AI hosts (`opencode-cli serve`, Antigravity/OpenCode/Claude Desktop/Codex hosts)
    /// or user-protected apps: NEVER killable by CLI/Agent/AutoReaper; UI requires valid single-use nonce.
    ProtectedOverrideableByUi,
    /// Regular MCP servers and unprotected user processes.
    Unprotected,
}

#[derive(Debug, Clone)]
struct StoredNonce {
    info: ConfirmNonce,
    consumed: bool,
}

#[derive(Debug, Default)]
pub struct PolicyEngine {
    nonces: HashMap<String, StoredNonce>,
    protected_apps: HashSet<String>,
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_protected_apps<I, S>(&mut self, apps: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.protected_apps = apps
            .into_iter()
            .map(|s| s.as_ref().trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
    }

    pub fn classify_target(&self, target: &KillTarget) -> TargetProtection {
        if is_absolute_hard_denied(target) {
            return TargetProtection::AbsoluteHardDeny;
        }
        if is_protected_ai_host(target) || self.is_user_protected(target) {
            return TargetProtection::ProtectedOverrideableByUi;
        }
        TargetProtection::Unprotected
    }

    pub fn is_protected_for_non_ui(&self, target: &KillTarget) -> bool {
        self.classify_target(target) != TargetProtection::Unprotected
    }

    pub fn mint_ui_confirm_nonce(
        &mut self,
        pid: u32,
        start_abstime: u64,
        action: &str,
        caller: &CallerKind,
    ) -> Result<ConfirmNonce> {
        self.mint_ui_confirm_nonce_at(pid, start_abstime, action, caller, current_epoch_secs())
    }

    pub fn mint_ui_confirm_nonce_at(
        &mut self,
        pid: u32,
        start_abstime: u64,
        action: &str,
        caller: &CallerKind,
        now_epoch_secs: i64,
    ) -> Result<ConfirmNonce> {
        let session_id = match caller {
            CallerKind::UiSession { session_id, .. } => *session_id,
            CallerKind::CliOrAgent { .. } | CallerKind::AutoReaper => {
                return Err(CoreError::ForbiddenProtectedTarget(
                    "only verified MCPPulse UI sessions may mint confirmation nonces".into(),
                ));
            }
        };

        if pid <= 1 || pid == std::process::id() {
            return Err(CoreError::ForbiddenProtectedTarget(format!(
                "pid {pid} is permanently protected"
            )));
        }

        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| CoreError::Syscall {
            op: "getrandom",
            detail: e.to_string(),
        })?;
        let nonce_hex = hex::encode(bytes);

        let info = ConfirmNonce {
            nonce: nonce_hex.clone(),
            pid,
            start_abstime,
            action: action.to_string(),
            ui_session_id: session_id,
            issued_at_epoch_secs: now_epoch_secs,
            expires_at_epoch_secs: now_epoch_secs.saturating_add(UI_CONFIRM_NONCE_TTL_SECS),
        };

        if self.nonces.len() >= 1024 {
            let cutoff = now_epoch_secs.saturating_sub(3600);
            self.nonces
                .retain(|_, v| !v.consumed && v.info.expires_at_epoch_secs >= cutoff);
        }

        self.nonces.insert(
            nonce_hex,
            StoredNonce {
                info: info.clone(),
                consumed: false,
            },
        );
        Ok(info)
    }

    pub fn check_kill_allowed(
        &mut self,
        target: &KillTarget,
        caller: &CallerKind,
        nonce: Option<&str>,
    ) -> Result<()> {
        self.check_kill_allowed_at(target, caller, nonce, current_epoch_secs())
    }

    pub fn check_kill_allowed_at(
        &mut self,
        target: &KillTarget,
        caller: &CallerKind,
        nonce: Option<&str>,
        now_epoch_secs: i64,
    ) -> Result<()> {
        self.check_kill_allowed_internal(target, caller, None, nonce, now_epoch_secs)
    }

    pub fn check_kill_allowed_for_action(
        &mut self,
        target: &KillTarget,
        caller: &CallerKind,
        expected_action: &str,
        nonce: Option<&str>,
        now_epoch_secs: i64,
    ) -> Result<()> {
        self.check_kill_allowed_internal(
            target,
            caller,
            Some(expected_action),
            nonce,
            now_epoch_secs,
        )
    }

    fn check_kill_allowed_internal(
        &mut self,
        target: &KillTarget,
        caller: &CallerKind,
        expected_action: Option<&str>,
        nonce: Option<&str>,
        now_epoch_secs: i64,
    ) -> Result<()> {
        let protection = self.classify_target(target);
        if protection == TargetProtection::AbsoluteHardDeny {
            return Err(CoreError::ForbiddenProtectedTarget(format!(
                "process '{}' (pid {}) is on immutable system/self denylist",
                target_label(target),
                target.identity.pid
            )));
        }

        match caller {
            CallerKind::CliOrAgent { .. } | CallerKind::AutoReaper => {
                if protection != TargetProtection::Unprotected {
                    return Err(CoreError::ForbiddenProtectedTarget(format!(
                        "process '{}' (pid {}) is protected and cannot be killed by CLI/Agent/Reaper",
                        target_label(target),
                        target.identity.pid
                    )));
                }
                if nonce.is_some() {
                    return Err(CoreError::ForbiddenProtectedTarget(
                        "non-UI callers cannot present UI confirmation nonces".into(),
                    ));
                }
                Ok(())
            }
            CallerKind::UiSession { session_id, .. } => {
                if let Some(nonce_str) = nonce {
                    self.validate_and_consume_nonce(
                        nonce_str,
                        target,
                        *session_id,
                        expected_action,
                        now_epoch_secs,
                    )
                } else if protection == TargetProtection::ProtectedOverrideableByUi {
                    Err(CoreError::ForbiddenProtectedTarget(format!(
                        "process '{}' (pid {}) requires single-use UI confirmation nonce",
                        target_label(target),
                        target.identity.pid
                    )))
                } else {
                    Ok(())
                }
            }
        }
    }

    fn validate_and_consume_nonce(
        &mut self,
        nonce_str: &str,
        target: &KillTarget,
        session_id: Uuid,
        expected_action: Option<&str>,
        now_epoch_secs: i64,
    ) -> Result<()> {
        let Some(stored) = self.nonces.get_mut(nonce_str) else {
            return Err(CoreError::ForbiddenProtectedTarget(
                "unknown or invalid UI confirmation nonce".into(),
            ));
        };

        if stored.consumed {
            return Err(CoreError::ForbiddenProtectedTarget(
                "UI confirmation nonce has already been used".into(),
            ));
        }

        let action_ok = match expected_action {
            Some(expected) => stored.info.action == expected,
            None => matches!(
                stored.info.action.as_str(),
                "kill" | "kill_protected" | "force_kill"
            ),
        };

        if stored.info.pid != target.identity.pid
            || stored.info.start_abstime != target.identity.start_abstime
            || stored.info.ui_session_id != session_id
            || !action_ok
        {
            return Err(CoreError::ForbiddenProtectedTarget(
                "UI confirmation nonce does not match target, action, or session".into(),
            ));
        }

        if now_epoch_secs > stored.info.expires_at_epoch_secs {
            return Err(CoreError::NonceExpired);
        }

        stored.consumed = true;
        Ok(())
    }

    fn is_user_protected(&self, target: &KillTarget) -> bool {
        if self.protected_apps.is_empty() {
            return false;
        }
        let comm_l = target.comm.to_ascii_lowercase();
        let exe_l = target.identity.exe_path.to_ascii_lowercase();
        let base_l = exe_basename_lower(&target.identity.exe_path);
        let app_l = target.app_name.as_deref().map(str::to_ascii_lowercase);
        let bundle_l = target.bundle_id.as_deref().map(str::to_ascii_lowercase);

        self.protected_apps.iter().any(|p| {
            comm_l == *p
                || base_l == *p
                || exe_l.contains(p)
                || app_l.as_deref() == Some(p.as_str())
                || bundle_l.as_deref() == Some(p.as_str())
        })
    }
}

pub fn is_absolute_hard_denied(target: &KillTarget) -> bool {
    let pid = target.identity.pid;
    if pid <= 1 || target.identity.uid == 0 || pid == std::process::id() {
        return true;
    }

    let comm_l = target.comm.to_ascii_lowercase();
    let exe_l = target.identity.exe_path.to_ascii_lowercase();
    let base_l = exe_basename_lower(&target.identity.exe_path);

    if exe_l.starts_with("/system/") || exe_l.contains("/mcppulse.app/") {
        return true;
    }

    matches!(
        comm_l.as_str(),
        "kernel_task"
            | "launchd"
            | "windowserver"
            | "loginwindow"
            | "mcp-pulsed"
            | "mcp-pulse-broker"
            | "mcp-pulse"
            | "mcppulse"
    ) || matches!(
        base_l.as_str(),
        "kernel_task"
            | "launchd"
            | "windowserver"
            | "loginwindow"
            | "mcp-pulsed"
            | "mcp-pulse-broker"
            | "mcp-pulse"
            | "mcppulse"
    )
}

pub fn is_protected_ai_host(target: &KillTarget) -> bool {
    if let Some(bid) = target.bundle_id.as_deref() {
        if crate::macos::bundle::map_bundle_id_to_host(bid).is_some()
            || matches!(
                bid.trim(),
                "com.anthropic.claudefordesktop"
                    | "com.microsoft.VSCode"
                    | "com.microsoft.VSCodeInsiders"
            )
        {
            return true;
        }
    }
    is_protected_ai_host_fields(&target.identity.exe_path, &target.comm, &target.args)
}

pub fn is_protected_ai_host_fields(exe_path: &str, comm: &str, args: &[String]) -> bool {
    let comm_l = comm.to_ascii_lowercase();
    let exe_l = exe_path.to_ascii_lowercase();
    let base_l = exe_basename_lower(exe_path);

    // `opencode-cli serve` or `opencode serve`
    let has_serve_arg = args.iter().any(|a| a == "serve");
    if has_serve_arg
        && (base_l.contains("opencode")
            || comm_l.contains("opencode")
            || args
                .iter()
                .any(|a| a.to_ascii_lowercase().contains("opencode")))
    {
        return true;
    }

    // Antigravity main, IDE & CLI hosts
    if exe_l.contains("/antigravity.app/")
        || exe_l.contains("/antigravity ide.app/")
        || exe_l.contains("/.gemini/bin/agy")
        || base_l == "antigravity"
        || (base_l == "agy" && exe_l.contains("/.gemini/"))
        || comm_l == "antigravity"
        || comm_l.starts_with("antigravity helper")
        || comm_l.starts_with("antigravity ide")
    {
        return true;
    }

    // OpenCode app & CLI host
    if exe_l.contains("/opencode.app/")
        || base_l == "opencode"
        || base_l == "opencode-cli"
        || comm_l == "opencode"
        || comm_l == "opencode-cli"
    {
        return true;
    }

    // Claude Desktop app
    if exe_l.contains("/claude.app/")
        || base_l == "claude"
        || comm_l == "claude"
        || comm_l.starts_with("claude helper")
    {
        return true;
    }

    // Codex host
    if exe_l.contains("/codex.app/")
        || base_l == "codex"
        || comm_l == "codex"
        || comm_l.starts_with("codex helper")
    {
        return true;
    }

    // Cursor & Windsurf app + helper/renderer processes (bundle-ID + canonical trusted path)
    if crate::macos::bundle::identify_bundled_ai_host_for_protection(exe_path).is_some() {
        return true;
    }
    if exe_path.is_empty()
        && (comm_l == "cursor"
            || comm_l.starts_with("cursor helper")
            || comm_l == "windsurf"
            || comm_l.starts_with("windsurf helper"))
    {
        return true;
    }

    false
}

fn exe_basename_lower(exe_path: &str) -> String {
    Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn target_label(target: &KillTarget) -> &str {
    if !target.comm.is_empty() {
        &target.comm
    } else if !target.identity.exe_path.is_empty() {
        &target.identity.exe_path
    } else {
        "unknown"
    }
}

pub fn current_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

use std::ffi::c_void;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::macos::c_char_array_to_string;
use crate::macos::proc_collect::kill_pgid_and_descendants;
use crate::macos::spawn::{spawn_clean, CleanSpawnSpec, CleanStdio};

const LSAPPINFO_PATH: &str = "/usr/bin/lsappinfo";
const LSAPPINFO_TIMEOUT: Duration = Duration::from_secs(2);
const LSAPPINFO_MAX_BYTES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForegroundResult {
    Active {
        bundle_id: Option<String>,
        pid: Option<u32>,
    },
    LockedOrOffConsole,
    Unknown,
}

impl ForegroundResult {
    pub fn active_bundle_id(&self) -> Option<&str> {
        match self {
            Self::Active { bundle_id, .. } => bundle_id.as_deref(),
            Self::LockedOrOffConsole | Self::Unknown => None,
        }
    }

    pub fn active_pid(&self) -> Option<u32> {
        match self {
            Self::Active { pid, .. } => *pid,
            Self::LockedOrOffConsole | Self::Unknown => None,
        }
    }

    /// Converts `Active` into `Some((bundle_id, pid))`, and `LockedOrOffConsole` / `Unknown` to `None`.
    pub fn into_active_option(self) -> Option<(Option<String>, Option<u32>)> {
        match self {
            Self::Active { bundle_id, pid } => Some((bundle_id, pid)),
            Self::LockedOrOffConsole | Self::Unknown => None,
        }
    }

    pub fn is_unknown(&self) -> bool {
        matches!(self, Self::Unknown)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    ActiveOnConsole,
    LockedOrOffConsole,
    Unknown,
}

type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFStringRef = *const c_void;
type CFIndex = isize;

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
const K_CF_NUMBER_SINT64_TYPE: isize = 4;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFAllocatorDefault: CFAllocatorRef;

    fn CFStringCreateWithBytes(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        num_bytes: CFIndex,
        encoding: u32,
        is_external_representation: u8,
    ) -> CFStringRef;
    fn CFDictionaryGetValue(dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(boolean: CFTypeRef) -> u8;
    fn CFNumberGetTypeID() -> usize;
    fn CFNumberGetValue(number: CFTypeRef, the_type: isize, value_ptr: *mut c_void) -> u8;
    fn CFStringGetTypeID() -> usize;
    fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
    fn CFStringGetMaximumSizeForEncoding(length: CFIndex, encoding: u32) -> CFIndex;
    fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut libc::c_char,
        buffer_size: CFIndex,
        encoding: u32,
    ) -> u8;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
}

struct CfGuard(CFTypeRef);

impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

/// Evaluates `CGSessionCopyCurrentDictionary` flags cleanly.
pub fn evaluate_session_flags(
    on_console: Option<bool>,
    screen_locked: Option<bool>,
    login_done: Option<bool>,
) -> SessionState {
    if screen_locked == Some(true) {
        return SessionState::LockedOrOffConsole;
    }
    if on_console != Some(true) {
        return SessionState::LockedOrOffConsole;
    }
    if login_done == Some(false) {
        return SessionState::LockedOrOffConsole;
    }
    SessionState::ActiveOnConsole
}

/// Queries macOS GUI session state via `CGSessionCopyCurrentDictionary`.
pub fn query_session_state() -> SessionState {
    unsafe {
        let dict = CGSessionCopyCurrentDictionary();
        if dict.is_null() {
            return SessionState::Unknown;
        }
        let _dict_guard = CfGuard(dict);
        let on_console = dict_get_bool(dict, "kCGSSessionOnConsoleKey");
        let screen_locked = dict_get_bool(dict, "CGSSessionScreenIsLocked");
        let login_done = dict_get_bool(dict, "kCGSSessionLoginDoneKey");
        evaluate_session_flags(on_console, screen_locked, login_done)
    }
}

/// Queries the frontmost GUI application via `CGSessionCopyCurrentDictionary` + `/usr/bin/lsappinfo`
/// spawned through `spawn_clean`. Fail-safe returns `ForegroundResult::Unknown` on error/timeout.
pub fn query_frontmost_foreground_app() -> ForegroundResult {
    match query_session_state() {
        SessionState::LockedOrOffConsole => return ForegroundResult::LockedOrOffConsole,
        SessionState::Unknown => return ForegroundResult::Unknown,
        SessionState::ActiveOnConsole => {}
    }

    let Some(front_out) = run_lsappinfo_bounded(&["front"]) else {
        return ForegroundResult::Unknown;
    };
    let Some(asn) = parse_lsappinfo_front_asn(&front_out) else {
        return ForegroundResult::Unknown;
    };

    let Some(info_out) =
        run_lsappinfo_bounded(&["info", "-only", "bundleid", "-only", "pid", &asn])
    else {
        return ForegroundResult::Unknown;
    };

    match parse_lsappinfo_info(&info_out) {
        Some((bundle_id, pid)) if bundle_id.is_some() || pid.is_some() => {
            ForegroundResult::Active { bundle_id, pid }
        }
        _ => ForegroundResult::Unknown,
    }
}

pub fn parse_lsappinfo_front_asn(output: &str) -> Option<String> {
    let trimmed = output.trim();
    if trimmed.is_empty() || trimmed.contains("[ NULL ]") {
        return None;
    }
    let token = trimmed.lines().next()?.trim().trim_end_matches(':').trim();
    if token.starts_with("ASN:") && token.len() > 4 {
        Some(token.to_string())
    } else {
        None
    }
}

pub fn parse_lsappinfo_info(output: &str) -> Option<(Option<String>, Option<u32>)> {
    let mut bundle_id: Option<String> = None;
    let mut pid: Option<u32> = None;
    let mut saw_any_field = false;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("bundleID=") {
            saw_any_field = true;
            let val = rest.trim();
            if val != "[ NULL ]" {
                let unquoted = val.trim_matches('"').trim();
                if !unquoted.is_empty() {
                    bundle_id = Some(unquoted.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("pid =") {
            saw_any_field = true;
            let pid_str = rest.split_whitespace().next().unwrap_or("");
            if let Ok(parsed) = pid_str.parse::<u32>() {
                if parsed > 0 {
                    pid = Some(parsed);
                }
            }
        } else if let Some(rest) = line.strip_prefix("pid=") {
            saw_any_field = true;
            let pid_str = rest.split_whitespace().next().unwrap_or("");
            if let Ok(parsed) = pid_str.parse::<u32>() {
                if parsed > 0 {
                    pid = Some(parsed);
                }
            }
        }
    }

    saw_any_field.then_some((bundle_id, pid))
}

fn run_lsappinfo_bounded(args: &[&str]) -> Option<String> {
    let spec = CleanSpawnSpec {
        program: PathBuf::from(LSAPPINFO_PATH),
        args: args.iter().map(|s| (*s).to_string()).collect(),
        clear_env: true,
        path_env: Some("/usr/bin:/bin".to_string()),
        stdin: CleanStdio::Null,
        stdout: CleanStdio::Piped,
        stderr: CleanStdio::Null,
        new_process_group: true,
        ..Default::default()
    };

    let mut child = spawn_clean(&spec, &[]).ok()?;
    let child_pid = child.id();
    let mut stdout = child.stdout.take()?;
    let fd = stdout.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let deadline = Instant::now() + LSAPPINFO_TIMEOUT;
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];

    loop {
        let now = Instant::now();
        if now >= deadline {
            kill_pgid_and_descendants(child_pid);
            let _ = child.wait();
            return None;
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .min(i32::MAX as u128) as libc::c_int;

        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, rem_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            kill_pgid_and_descendants(child_pid);
            let _ = child.wait();
            return None;
        }
        if rc == 0 {
            kill_pgid_and_descendants(child_pid);
            let _ = child.wait();
            return None;
        }

        match stdout.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(LSAPPINFO_MAX_BYTES.saturating_sub(buf.len()));
                buf.extend_from_slice(&chunk[..take]);
                if buf.len() >= LSAPPINFO_MAX_BYTES {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                kill_pgid_and_descendants(child_pid);
                let _ = child.wait();
                return None;
            }
        }
    }

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_pgid_and_descendants(child_pid);
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => break None,
        }
    }?;

    if !status.success() {
        return None;
    }

    String::from_utf8(buf).ok()
}

unsafe fn dict_get_bool(dict: CFDictionaryRef, key_name: &str) -> Option<bool> {
    let key = CFStringCreateWithBytes(
        kCFAllocatorDefault,
        key_name.as_ptr(),
        key_name.len() as CFIndex,
        K_CF_STRING_ENCODING_UTF8,
        0,
    );
    if key.is_null() {
        return None;
    }
    let _key_guard = CfGuard(key);

    let val = CFDictionaryGetValue(dict, key);
    if val.is_null() {
        return None;
    }
    let tid = CFGetTypeID(val);
    if tid == CFBooleanGetTypeID() {
        return Some(CFBooleanGetValue(val) != 0);
    }
    if tid == CFNumberGetTypeID() {
        let mut num: i64 = 0;
        if CFNumberGetValue(
            val,
            K_CF_NUMBER_SINT64_TYPE,
            (&mut num as *mut i64) as *mut c_void,
        ) != 0
        {
            return Some(num != 0);
        }
    }
    if tid == CFStringGetTypeID() {
        let cf_str = val as CFStringRef;
        let len = CFStringGetLength(cf_str);
        let max_size = CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) + 1;
        if max_size > 0 {
            let mut buf = vec![0 as libc::c_char; max_size as usize];
            if CFStringGetCString(
                cf_str,
                buf.as_mut_ptr(),
                max_size,
                K_CF_STRING_ENCODING_UTF8,
            ) != 0
            {
                let s = c_char_array_to_string(&buf);
                return match s.trim() {
                    "1" | "true" | "TRUE" | "YES" => Some(true),
                    "0" | "false" | "FALSE" | "NO" => Some(false),
                    _ => None,
                };
            }
        }
    }
    None
}

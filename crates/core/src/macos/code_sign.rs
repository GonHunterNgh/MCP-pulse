use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::macos::c_char_array_to_string;
use crate::macos::proc_collect::{read_process_pidpath, read_process_rusage_sample};
use crate::{CoreError, Result};

pub const STRICT_PEER_AUTH_COMPILE_TIME: bool = cfg!(feature = "release-codesign");

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAuditToken(pub [u32; 8]);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerCodeSignStatus {
    Valid {
        identifier: String,
        team_id: Option<String>,
    },
    IdentifierMismatch {
        expected: String,
        actual: Option<String>,
    },
    InvalidSignature {
        os_status: i32,
    },
    UnsignedOrError {
        os_status: i32,
    },
}

type OSStatus = i32;
type CFIndex = isize;
type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFDataRef = *const c_void;
type CFStringRef = *const c_void;
type CFURLRef = *const c_void;
type SecCodeRef = *const c_void;
type SecStaticCodeRef = *const c_void;
type SecRequirementRef = *const c_void;
type SecCSFlags = u32;

const ERR_SEC_SUCCESS: OSStatus = 0;
const ERR_SEC_CS_UNSIGNED: OSStatus = -67062;
const ERR_SEC_CS_NO_SUCH_CODE: OSStatus = -67065;
const K_SEC_CS_DEFAULT_FLAGS: SecCSFlags = 0;
const K_SEC_CS_SIGNING_INFORMATION: SecCSFlags = 1 << 1;
const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFAllocatorDefault: CFAllocatorRef;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;

    fn CFDataCreate(allocator: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
    fn CFURLCreateFromFileSystemRepresentation(
        allocator: CFAllocatorRef,
        buffer: *const u8,
        buf_len: CFIndex,
        is_directory: u8,
    ) -> CFURLRef;
    fn CFStringCreateWithBytes(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        num_bytes: CFIndex,
        encoding: u32,
        is_external_representation: u8,
    ) -> CFStringRef;
    fn CFDictionaryCreate(
        allocator: CFAllocatorRef,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: CFIndex,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFDictionaryRef;
    fn CFDictionaryGetValue(dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
    fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
    fn CFStringGetMaximumSizeForEncoding(length: CFIndex, encoding: u32) -> CFIndex;
    fn CFStringGetCString(
        the_string: CFStringRef,
        buffer: *mut libc::c_char,
        buffer_size: CFIndex,
        encoding: u32,
    ) -> u8;
    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFStringGetTypeID() -> usize;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecGuestAttributeAudit: CFStringRef;
    static kSecCodeInfoIdentifier: CFStringRef;
    static kSecCodeInfoTeamIdentifier: CFStringRef;

    fn SecCodeCopySelf(flags: SecCSFlags, self_code: *mut SecCodeRef) -> OSStatus;
    fn SecStaticCodeCreateWithPath(
        path: CFURLRef,
        flags: SecCSFlags,
        static_code: *mut SecStaticCodeRef,
    ) -> OSStatus;
    fn SecCodeCopyGuestWithAttributes(
        host: SecCodeRef,
        attributes: CFDictionaryRef,
        flags: SecCSFlags,
        guest: *mut SecCodeRef,
    ) -> OSStatus;
    fn SecRequirementCreateWithString(
        text: CFStringRef,
        flags: SecCSFlags,
        requirement: *mut SecRequirementRef,
    ) -> OSStatus;
    fn SecCodeCheckValidity(
        code: SecCodeRef,
        flags: SecCSFlags,
        requirement: SecRequirementRef,
    ) -> OSStatus;
    fn SecCodeCopySigningInformation(
        code: SecCodeRef,
        flags: SecCSFlags,
        information: *mut CFDictionaryRef,
    ) -> OSStatus;
}

struct CfGuard(CFTypeRef);

impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

pub fn embedded_apple_team_id() -> Option<&'static str> {
    if STRICT_PEER_AUTH_COMPILE_TIME {
        option_env!("MCPPULSE_EMBEDDED_TEAM_ID").filter(|s| !s.is_empty())
    } else {
        None
    }
}

pub fn build_info_json(role: &str) -> String {
    let signing_mode = if STRICT_PEER_AUTH_COMPILE_TIME {
        "release-codesign"
    } else {
        "adhoc-oss"
    };
    serde_json::json!({
        "role": role,
        "version": env!("CARGO_PKG_VERSION"),
        "signing_mode": signing_mode,
        "embedded_team_id": embedded_apple_team_id(),
        "strict_peer_auth": STRICT_PEER_AUTH_COMPILE_TIME,
    })
    .to_string()
}

pub fn normalize_role_identifier(role: &str) -> Result<String> {
    let trimmed = role.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err(CoreError::InvalidState(format!(
            "invalid code-sign role identifier '{role}'"
        )));
    }
    if trimmed.starts_with("dev.mcppulse.") {
        Ok(trimmed.to_string())
    } else {
        Ok(format!("dev.mcppulse.{trimmed}"))
    }
}

pub fn designated_requirement_string(role: &str, team_id: &str) -> Result<String> {
    let identifier = normalize_role_identifier(role)?;
    if team_id.len() != 10 || !team_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(CoreError::InvalidState(format!(
            "invalid Apple Team ID '{team_id}'"
        )));
    }
    Ok(format!(
        "identifier \"{identifier}\" and anchor apple generic and certificate leaf[subject.OU] = \"{team_id}\""
    ))
}

pub fn verify_self_code_signature(role: &str) -> Result<()> {
    let expected_id = normalize_role_identifier(role)?;
    if !STRICT_PEER_AUTH_COMPILE_TIME {
        return Ok(());
    }
    let team_id = embedded_apple_team_id().ok_or_else(|| {
        CoreError::InvalidState("release-codesign enabled without MCPPULSE_APPLE_TEAM_ID".into())
    })?;
    let dr_str = designated_requirement_string(&expected_id, team_id)?;

    unsafe {
        let mut self_code: SecCodeRef = ptr::null();
        let copy_rc = SecCodeCopySelf(K_SEC_CS_DEFAULT_FLAGS, &mut self_code);
        if copy_rc != ERR_SEC_SUCCESS || self_code.is_null() {
            return Err(CoreError::Syscall {
                op: "SecCodeCopySelf",
                detail: format!("OSStatus {copy_rc}"),
            });
        }
        let _code_guard = CfGuard(self_code);

        let req = create_sec_requirement(&dr_str)?;
        let _req_guard = CfGuard(req);

        let valid_rc = SecCodeCheckValidity(self_code, K_SEC_CS_DEFAULT_FLAGS, req);
        if valid_rc != ERR_SEC_SUCCESS {
            return Err(CoreError::Syscall {
                op: "SecCodeCheckValidity(self)",
                detail: format!("OSStatus {valid_rc}"),
            });
        }

        let mut info_dict: CFDictionaryRef = ptr::null();
        let info_rc =
            SecCodeCopySigningInformation(self_code, K_SEC_CS_SIGNING_INFORMATION, &mut info_dict);
        if info_rc != ERR_SEC_SUCCESS || info_dict.is_null() {
            return Err(CoreError::Syscall {
                op: "SecCodeCopySigningInformation(self)",
                detail: format!("OSStatus {info_rc}"),
            });
        }
        let _info_guard = CfGuard(info_dict);

        let actual_id = dict_get_cfstring(info_dict, kSecCodeInfoIdentifier);
        let actual_team = dict_get_cfstring(info_dict, kSecCodeInfoTeamIdentifier);
        if actual_id.as_deref() != Some(expected_id.as_str())
            || actual_team.as_deref() != Some(team_id)
        {
            return Err(CoreError::InvalidState(format!(
                "self code signature mismatch: expected ({expected_id}, {team_id}), found ({actual_id:?}, {actual_team:?})"
            )));
        }
    }
    Ok(())
}

pub fn verify_peer_audit_token(
    token: PeerAuditToken,
    expected_bundle_id: &str,
) -> PeerCodeSignStatus {
    verify_peer_audit_token_inner(token, expected_bundle_id, None)
}

pub fn verify_peer_audit_token_strict(
    token: PeerAuditToken,
    role: &str,
    strict: bool,
) -> Result<PeerCodeSignStatus> {
    let effective_strict = STRICT_PEER_AUTH_COMPILE_TIME || strict;
    let expected_id = normalize_role_identifier(role)?;
    let dr = if STRICT_PEER_AUTH_COMPILE_TIME {
        let team_id = embedded_apple_team_id().ok_or_else(|| {
            CoreError::InvalidState(
                "release-codesign enabled without MCPPULSE_APPLE_TEAM_ID".into(),
            )
        })?;
        Some(designated_requirement_string(&expected_id, team_id)?)
    } else {
        None
    };

    let status = verify_peer_audit_token_inner(token, &expected_id, dr.as_deref());
    match &status {
        PeerCodeSignStatus::Valid { team_id, .. } => {
            if let Some(expected_team) = embedded_apple_team_id() {
                if team_id.as_deref() != Some(expected_team) {
                    return Err(CoreError::InvalidState(format!(
                        "peer team_id mismatch: expected {expected_team}, found {team_id:?}"
                    )));
                }
            }
            Ok(status)
        }
        PeerCodeSignStatus::InvalidSignature { os_status } => Err(CoreError::InvalidState(
            format!("peer invalid code signature (OSStatus {os_status})"),
        )),
        PeerCodeSignStatus::IdentifierMismatch { expected, actual } => {
            if effective_strict
                || actual
                    .as_deref()
                    .is_some_and(|id| id.starts_with("dev.mcppulse."))
            {
                Err(CoreError::InvalidState(format!(
                    "peer identifier mismatch: expected {expected}, actual {actual:?}"
                )))
            } else {
                Ok(status)
            }
        }
        PeerCodeSignStatus::UnsignedOrError { os_status } => {
            if effective_strict {
                Err(CoreError::InvalidState(format!(
                    "peer unsigned or unverifiable under strict auth (OSStatus {os_status})"
                )))
            } else {
                Ok(status)
            }
        }
    }
}

fn verify_peer_audit_token_inner(
    token: PeerAuditToken,
    expected_bundle_id: &str,
    designated_requirement: Option<&str>,
) -> PeerCodeSignStatus {
    unsafe {
        let token_bytes = std::slice::from_raw_parts(
            token.0.as_ptr() as *const u8,
            std::mem::size_of::<PeerAuditToken>(),
        );
        let audit_data = CFDataCreate(
            kCFAllocatorDefault,
            token_bytes.as_ptr(),
            token_bytes.len() as CFIndex,
        );
        if audit_data.is_null() {
            return PeerCodeSignStatus::UnsignedOrError { os_status: -1 };
        }
        let _audit_guard = CfGuard(audit_data);

        let keys = [kSecGuestAttributeAudit];
        let vals = [audit_data];
        let attrs = CFDictionaryCreate(
            kCFAllocatorDefault,
            keys.as_ptr(),
            vals.as_ptr(),
            1,
            &kCFTypeDictionaryKeyCallBacks as *const c_void,
            &kCFTypeDictionaryValueCallBacks as *const c_void,
        );
        if attrs.is_null() {
            return PeerCodeSignStatus::UnsignedOrError { os_status: -1 };
        }
        let _attrs_guard = CfGuard(attrs);

        let mut guest: SecCodeRef = ptr::null();
        let copy_status =
            SecCodeCopyGuestWithAttributes(ptr::null(), attrs, K_SEC_CS_DEFAULT_FLAGS, &mut guest);
        if copy_status != ERR_SEC_SUCCESS || guest.is_null() {
            return PeerCodeSignStatus::UnsignedOrError {
                os_status: copy_status,
            };
        }
        let _guest_guard = CfGuard(guest);

        let req_guard = match designated_requirement {
            Some(dr) => match create_sec_requirement(dr) {
                Ok(req) => Some(CfGuard(req)),
                Err(_) => return PeerCodeSignStatus::InvalidSignature { os_status: -1 },
            },
            None => None,
        };
        let req_ptr = req_guard.as_ref().map_or(ptr::null(), |g| g.0);

        let valid_status = SecCodeCheckValidity(guest, K_SEC_CS_DEFAULT_FLAGS, req_ptr);
        if valid_status != ERR_SEC_SUCCESS {
            return if valid_status == ERR_SEC_CS_UNSIGNED || valid_status == ERR_SEC_CS_NO_SUCH_CODE
            {
                PeerCodeSignStatus::UnsignedOrError {
                    os_status: valid_status,
                }
            } else {
                PeerCodeSignStatus::InvalidSignature {
                    os_status: valid_status,
                }
            };
        }

        let mut info_dict: CFDictionaryRef = ptr::null();
        let info_status =
            SecCodeCopySigningInformation(guest, K_SEC_CS_SIGNING_INFORMATION, &mut info_dict);
        if info_status != ERR_SEC_SUCCESS || info_dict.is_null() {
            return PeerCodeSignStatus::UnsignedOrError {
                os_status: info_status,
            };
        }
        let _info_guard = CfGuard(info_dict);

        let identifier = dict_get_cfstring(info_dict, kSecCodeInfoIdentifier);
        let team_id = dict_get_cfstring(info_dict, kSecCodeInfoTeamIdentifier);

        match identifier {
            Some(ref id) if id == expected_bundle_id => PeerCodeSignStatus::Valid {
                identifier: id.clone(),
                team_id,
            },
            actual => PeerCodeSignStatus::IdentifierMismatch {
                expected: expected_bundle_id.to_string(),
                actual,
            },
        }
    }
}

unsafe fn create_sec_requirement(dr: &str) -> Result<SecRequirementRef> {
    let cf_str = CFStringCreateWithBytes(
        kCFAllocatorDefault,
        dr.as_ptr(),
        dr.len() as CFIndex,
        K_CF_STRING_ENCODING_UTF8,
        0,
    );
    if cf_str.is_null() {
        return Err(CoreError::Syscall {
            op: "CFStringCreateWithBytes",
            detail: "failed to allocate CFString for SecRequirement".into(),
        });
    }
    let _str_guard = CfGuard(cf_str);
    let mut req: SecRequirementRef = ptr::null();
    let rc = SecRequirementCreateWithString(cf_str, K_SEC_CS_DEFAULT_FLAGS, &mut req);
    if rc != ERR_SEC_SUCCESS || req.is_null() {
        return Err(CoreError::Syscall {
            op: "SecRequirementCreateWithString",
            detail: format!("OSStatus {rc}"),
        });
    }
    Ok(req)
}

unsafe fn dict_get_cfstring(dict: CFDictionaryRef, key: CFStringRef) -> Option<String> {
    let val = CFDictionaryGetValue(dict, key);
    if val.is_null() || CFGetTypeID(val) != CFStringGetTypeID() {
        return None;
    }
    let cf_str = val as CFStringRef;
    let len = CFStringGetLength(cf_str);
    let max_size = CFStringGetMaximumSizeForEncoding(len, K_CF_STRING_ENCODING_UTF8) + 1;
    if max_size <= 0 {
        return None;
    }
    let mut buf = vec![0 as libc::c_char; max_size as usize];
    let ok = CFStringGetCString(
        cf_str,
        buf.as_mut_ptr(),
        max_size,
        K_CF_STRING_ENCODING_UTF8,
    );
    if ok == 0 {
        return None;
    }
    Some(c_char_array_to_string(&buf))
}

const STATIC_SIGNING_ID_CACHE_MAX_ENTRIES: usize = 512;
const STATIC_SIGNING_ID_CACHE_TTL: Duration = Duration::from_secs(600);

type StaticSigningIdCacheKey = (PathBuf, u64, u64, u64, i64, i64);

#[derive(Debug, Clone)]
struct StaticSigningCacheEntry {
    last_used: Instant,
    last_used_seq: u64,
    value: Option<String>,
}

#[derive(Debug, Default)]
struct StaticSigningIdCache {
    entries: HashMap<StaticSigningIdCacheKey, StaticSigningCacheEntry>,
    next_seq: u64,
}

impl StaticSigningIdCache {
    fn bump_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn get(&mut self, key: &StaticSigningIdCacheKey, now: Instant) -> Option<Option<String>> {
        let expired = self
            .entries
            .get(key)
            .is_some_and(|e| now.duration_since(e.last_used) >= STATIC_SIGNING_ID_CACHE_TTL);
        if expired {
            self.entries.remove(key);
            return None;
        }
        let seq = self.bump_seq();
        let entry = self.entries.get_mut(key)?;
        entry.last_used = now;
        entry.last_used_seq = seq;
        Some(entry.value.clone())
    }

    fn insert(
        &mut self,
        key: StaticSigningIdCacheKey,
        value: Option<String>,
        now: Instant,
        max_entries: usize,
    ) {
        let seq = self.bump_seq();
        if !self.entries.contains_key(&key) && self.entries.len() >= max_entries {
            self.entries
                .retain(|_, e| now.duration_since(e.last_used) < STATIC_SIGNING_ID_CACHE_TTL);
            if self.entries.len() >= max_entries {
                let target_len = max_entries.saturating_sub((max_entries / 4).max(1));
                let remove_count = self.entries.len().saturating_sub(target_len).max(1);
                let mut seqs: Vec<u64> = self.entries.values().map(|e| e.last_used_seq).collect();
                let pivot = remove_count.saturating_sub(1).min(seqs.len() - 1);
                let (_, &mut cutoff_seq, _) = seqs.select_nth_unstable(pivot);
                self.entries.retain(|_, e| e.last_used_seq > cutoff_seq);
            }
        }
        self.entries.insert(
            key,
            StaticSigningCacheEntry {
                last_used: now,
                last_used_seq: seq,
                value,
            },
        );
    }
}

static STATIC_SIGNING_ID_CACHE: OnceLock<Mutex<StaticSigningIdCache>> = OnceLock::new();

fn static_signing_id_cache() -> &'static Mutex<StaticSigningIdCache> {
    STATIC_SIGNING_ID_CACHE.get_or_init(|| Mutex::new(StaticSigningIdCache::default()))
}

/// Extracts the static code-signing `kSecCodeInfoIdentifier` for an on-disk binary or `.app` bundle.
/// Results are cached by `(path, dev, ino, size, mtime_ns, ctime_ns)` (bounded 512 entries with
/// expired + oldest-used eviction) so repeated 2-second telemetry ticks do not re-invoke
/// Security.framework on unchanged binaries.
pub fn static_signing_identifier(path: &Path) -> Option<String> {
    let raw_bytes = path.as_os_str().as_encoded_bytes();
    if raw_bytes.is_empty() {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    let mtime_ns = meta
        .mtime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.mtime_nsec());
    let ctime_ns = meta
        .ctime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.ctime_nsec());
    let cache_key = (
        path.to_path_buf(),
        meta.dev(),
        meta.ino(),
        meta.size(),
        mtime_ns,
        ctime_ns,
    );
    let now = Instant::now();
    {
        let mut cache = static_signing_id_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(hit) = cache.get(&cache_key, now) {
            return hit;
        }
    }

    let is_dir = u8::from(meta.is_dir());
    let computed = unsafe {
        let url = CFURLCreateFromFileSystemRepresentation(
            kCFAllocatorDefault,
            raw_bytes.as_ptr(),
            raw_bytes.len() as CFIndex,
            is_dir,
        );
        if url.is_null() {
            return None;
        }
        let _url_guard = CfGuard(url);

        let mut static_code: SecStaticCodeRef = ptr::null();
        let rc = SecStaticCodeCreateWithPath(url, K_SEC_CS_DEFAULT_FLAGS, &mut static_code);
        if rc != ERR_SEC_SUCCESS || static_code.is_null() {
            None
        } else {
            let _code_guard = CfGuard(static_code);

            let mut info_dict: CFDictionaryRef = ptr::null();
            let info_rc = SecCodeCopySigningInformation(
                static_code,
                K_SEC_CS_SIGNING_INFORMATION,
                &mut info_dict,
            );
            if info_rc != ERR_SEC_SUCCESS || info_dict.is_null() {
                None
            } else {
                let _info_guard = CfGuard(info_dict);
                dict_get_cfstring(info_dict, kSecCodeInfoIdentifier)
            }
        }
    };

    let mut cache = static_signing_id_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    cache.insert(
        cache_key,
        computed.clone(),
        Instant::now(),
        STATIC_SIGNING_ID_CACHE_MAX_ENTRIES,
    );
    computed
}

/// Verifies that the peer executable (`proc_pidpath`) is a non-symlink regular file whose
/// `(st_dev, st_ino)` matches at least one non-symlink regular binary in `expected_bins`.
/// Never uses `fs::canonicalize` fallback (`G0-C1`, `SPEC_V2_3.md §2.2`).
pub fn verify_peer_executable_non_symlink_inode(
    pid: u32,
    expected_bins: &[PathBuf],
) -> Result<bool> {
    let Some(peer_exe) = read_process_pidpath(pid) else {
        return Ok(false);
    };
    let peer_meta = match fs::symlink_metadata(Path::new(&peer_exe)) {
        Ok(m) => m,
        Err(_) => return Ok(false),
    };
    if peer_meta.file_type().is_symlink() || !peer_meta.is_file() {
        return Ok(false);
    }
    let peer_dev = peer_meta.dev();
    let peer_ino = peer_meta.ino();

    for exp in expected_bins {
        let Ok(exp_meta) = fs::symlink_metadata(exp) else {
            continue;
        };
        if !exp_meta.file_type().is_symlink()
            && exp_meta.is_file()
            && exp_meta.dev() == peer_dev
            && exp_meta.ino() == peer_ino
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Validates that `dir` is an existing non-symlink directory owned by `geteuid()` with `0700`
/// permissions (`mode & 0o077 == 0`) before socket bind/connect.
pub fn verify_socket_dir_0700(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    let expected_uid = unsafe { libc::geteuid() };
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || meta.uid() != expected_uid
        || (meta.mode() & 0o077) != 0
    {
        return Err(CoreError::UnsafeDirectory(dir.display().to_string()));
    }
    Ok(())
}

pub fn read_boot_session_uuid() -> Option<String> {
    let name = b"kern.bootsessionuuid\0";
    let mut buf = [0 as libc::c_char; 128];
    let mut size = buf.len();
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr() as *const libc::c_char,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || size == 0 {
        return None;
    }
    let len = size.min(buf.len());
    let uuid = c_char_array_to_string(&buf[..len]);
    if uuid.is_empty() {
        None
    } else {
        Some(uuid)
    }
}

pub fn clock_uptime_raw_secs() -> u64 {
    read_clock_secs(libc::CLOCK_UPTIME_RAW)
}

pub fn clock_monotonic_raw_secs() -> u64 {
    read_clock_secs(libc::CLOCK_MONOTONIC_RAW)
}

fn read_clock_secs(clk_id: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(clk_id, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 {
        ts.tv_sec as u64
    } else {
        0
    }
}

pub fn read_proc_start_abstime(pid: u32) -> Option<u64> {
    read_process_rusage_sample(pid).map(|(start_abstime, _, _)| start_abstime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    #[test]
    fn test_build_info_strict_auth_and_clocks() {
        let info: serde_json::Value = serde_json::from_str(&build_info_json("daemon")).unwrap();
        assert_eq!(info["role"], "daemon");
        assert_eq!(info["signing_mode"], "adhoc-oss");
        assert_eq!(info["strict_peer_auth"], false);
        assert!(info["embedded_team_id"].is_null());

        // Self check passes in adhoc-oss mode
        verify_self_code_signature("daemon").unwrap();

        // Zeroed audit token fails closed when strict == true, succeeds only when strict == false
        assert!(verify_peer_audit_token_strict(PeerAuditToken([0; 8]), "cli", true).is_err());
        assert!(verify_peer_audit_token_strict(PeerAuditToken([0; 8]), "cli", false).is_ok());

        // Real macOS clocks & boot session UUID
        assert!(read_boot_session_uuid().is_some());
        assert!(clock_monotonic_raw_secs() > 0);
        let _ = clock_uptime_raw_secs();
        assert!(read_proc_start_abstime(std::process::id()).unwrap_or(0) > 0);
    }

    #[test]
    fn test_verify_peer_executable_non_symlink_inode_and_socket_dir_0700() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("sock_dir");
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        verify_socket_dir_0700(&dir).unwrap();

        // Group/other permissions rejected
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            verify_socket_dir_0700(&dir),
            Err(CoreError::UnsafeDirectory(_))
        ));

        // Symlink directory rejected
        let link_dir = tmp.path().join("sock_link");
        symlink(&dir, &link_dir).unwrap();
        assert!(matches!(
            verify_socket_dir_0700(&link_dir),
            Err(CoreError::UnsafeDirectory(_))
        ));

        // Peer executable inode check: matching current_exe succeeds, symlink to current_exe fails!
        let cur_exe = std::env::current_exe().unwrap();
        let pid = std::process::id();
        assert!(
            verify_peer_executable_non_symlink_inode(pid, std::slice::from_ref(&cur_exe)).unwrap()
        );

        let sym_exe = tmp.path().join("sym_bin");
        symlink(&cur_exe, &sym_exe).unwrap();
        assert!(!verify_peer_executable_non_symlink_inode(pid, &[sym_exe]).unwrap());
    }

    #[test]
    fn test_static_signing_id_cache_evicts_expired_and_oldest_without_full_clear() {
        let mut cache = StaticSigningIdCache::default();
        let t0 = Instant::now();
        let make_key = |i: u64| (PathBuf::from(format!("/bin/tool-{i}")), 1, i, 100, 1, 1);

        for i in 0..8 {
            cache.insert(make_key(i), Some(format!("id.{i}")), t0, 8);
        }
        assert_eq!(cache.entries.len(), 8);

        // Touch keys 0 and 1 so they become the most recently used entries.
        assert_eq!(cache.get(&make_key(0), t0), Some(Some("id.0".into())));
        assert_eq!(cache.get(&make_key(1), t0), Some(Some("id.1".into())));

        // Inserting a 9th entry evicts only the oldest batch (~25%), preserving hot entries.
        cache.insert(make_key(8), Some("id.8".into()), t0, 8);
        assert!(cache.entries.len() <= 8);
        assert!(cache.entries.len() >= 6);
        assert_eq!(cache.get(&make_key(0), t0), Some(Some("id.0".into())));
        assert_eq!(cache.get(&make_key(1), t0), Some(Some("id.1".into())));
        assert_eq!(cache.get(&make_key(8), t0), Some(Some("id.8".into())));
        assert_eq!(cache.get(&make_key(2), t0), None);

        // Expired entries are evicted on lookup and pruned when inserting at capacity.
        let t_expired = t0 + STATIC_SIGNING_ID_CACHE_TTL + Duration::from_secs(1);
        assert_eq!(cache.get(&make_key(0), t_expired), None);
        while cache.entries.len() < 8 {
            let next_i = 100 + cache.entries.len() as u64;
            cache.insert(make_key(next_i), Some("old".into()), t0, 8);
        }
        cache.insert(make_key(9), Some("id.9".into()), t_expired, 8);
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(
            cache.get(&make_key(9), t_expired),
            Some(Some("id.9".into()))
        );
    }
}

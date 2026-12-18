use std::collections::BTreeSet;
use std::ffi::c_void;
use std::ptr;

use secrecy::zeroize::Zeroize;
use secrecy::{ExposeSecret, SecretString};

use crate::CoreError;

pub const DEFAULT_KEYCHAIN_SERVICE: &str = "dev.mcppulse.secrets";
pub const KEYCHAIN_URI_PREFIX: &str = "keychain://";
pub const MAX_KEYCHAIN_URI_LEN: usize = 256;

pub const ERR_SEC_SUCCESS: i32 = 0;
pub const ERR_SEC_USER_CANCELED: i32 = -128;
pub const ERR_SEC_NOT_AVAILABLE: i32 = -25291;
pub const ERR_SEC_AUTH_FAILED: i32 = -25293;
pub const ERR_SEC_NO_SUCH_KEYCHAIN: i32 = -25294;
pub const ERR_SEC_DUPLICATE_ITEM: i32 = -25299;
pub const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;
pub const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;

/// Structured error returned by macOS Keychain URI parsing and `Security.framework` FFI calls.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeychainError {
    #[error("invalid keychain input: {0}")]
    InvalidUri(String),
    #[error(
        "ERR_KEYCHAIN_LOCKED: macOS Keychain is locked or requires user interaction (OSStatus {os_status})"
    )]
    Locked { os_status: i32 },
    #[error("keychain item not found for '{service}/{account}'")]
    NotFound { service: String, account: String },
    #[error(
        "ERR_KEYCHAIN_UNAVAILABLE: macOS Keychain operation '{op}' failed (OSStatus {os_status})"
    )]
    Unavailable { op: &'static str, os_status: i32 },
    #[error("keychain item data for '{service}/{account}' is not valid UTF-8")]
    InvalidUtf8 { service: String, account: String },
}

impl KeychainError {
    pub fn is_locked(&self) -> bool {
        matches!(self, Self::Locked { .. })
    }

    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::NotFound { .. })
    }

    pub fn is_unavailable(&self) -> bool {
        matches!(self, Self::Unavailable { .. })
    }
}

impl From<KeychainError> for CoreError {
    fn from(err: KeychainError) -> Self {
        match err {
            KeychainError::InvalidUri(msg) => {
                CoreError::InvalidState(format!("invalid keychain input: {msg}"))
            }
            KeychainError::Locked { os_status } => CoreError::Syscall {
                op: "SecItemCopyMatching",
                detail: format!(
                    "ERR_KEYCHAIN_LOCKED: macOS Keychain is locked or requires user interaction (OSStatus {os_status})"
                ),
            },
            KeychainError::NotFound { service, account } => CoreError::InvalidState(format!(
                "keychain item not found for '{service}/{account}'"
            )),
            KeychainError::Unavailable { op, os_status } => CoreError::Syscall {
                op,
                detail: format!("ERR_KEYCHAIN_UNAVAILABLE: OSStatus {os_status}"),
            },
            KeychainError::InvalidUtf8 { service, account } => CoreError::InvalidState(format!(
                "keychain item data for '{service}/{account}' is not valid UTF-8"
            )),
        }
    }
}

pub type KeychainResult<T> = std::result::Result<T, KeychainError>;

/// Validated reference to a macOS generic-password Keychain item (`service`, `account`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeychainRef {
    pub service: String,
    pub account: String,
}

impl KeychainRef {
    /// Creates a validated `KeychainRef` for an explicit `(service, account)` pair.
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> KeychainResult<Self> {
        let service = service.into();
        let account = account.into();
        validate_keychain_segment(&service, "service")?;
        validate_keychain_segment(&account, "account")?;
        let candidate = Self { service, account };
        let formatted = candidate.format_keychain_uri();
        if formatted.len() > MAX_KEYCHAIN_URI_LEN {
            return Err(KeychainError::InvalidUri(format!(
                "keychain URI exceeds {MAX_KEYCHAIN_URI_LEN} bytes"
            )));
        }
        Ok(candidate)
    }

    /// Creates a validated `KeychainRef` under `DEFAULT_KEYCHAIN_SERVICE`.
    pub fn with_default_service(account: impl Into<String>) -> KeychainResult<Self> {
        Self::new(DEFAULT_KEYCHAIN_SERVICE, account)
    }

    /// Formats this reference as canonical `keychain://<service>/<account>`.
    pub fn format_keychain_uri(&self) -> String {
        format!("{KEYCHAIN_URI_PREFIX}{}/{}", self.service, self.account)
    }
}

/// Returns `true` if `raw` begins with the `"keychain://"` URI prefix.
pub fn is_keychain_uri(raw: &str) -> bool {
    raw.starts_with(KEYCHAIN_URI_PREFIX)
}

/// Parses a `keychain://<service>/<account>` or shorthand `keychain://<item>` URI.
///
/// - Returns `Ok(None)` if `raw` does not start with `"keychain://"`.
/// - Returns `Err(KeychainError::InvalidUri(_))` if the URI is malformed, empty,
///   contains whitespace, control characters, `".."`, backslashes, extra slashes,
///   or exceeds 256 bytes.
pub fn parse_keychain_uri(raw: &str) -> KeychainResult<Option<KeychainRef>> {
    let Some(rest) = raw.strip_prefix(KEYCHAIN_URI_PREFIX) else {
        return Ok(None);
    };

    if raw.len() > MAX_KEYCHAIN_URI_LEN {
        return Err(KeychainError::InvalidUri(format!(
            "URI exceeds maximum length of {MAX_KEYCHAIN_URI_LEN} bytes"
        )));
    }

    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(KeychainError::InvalidUri(
            "URI must not contain whitespace or control characters".into(),
        ));
    }

    if rest.is_empty() {
        return Err(KeychainError::InvalidUri(
            "missing keychain account/service".into(),
        ));
    }

    let parts: Vec<&str> = rest.split('/').collect();
    let (service, account) = match parts.as_slice() {
        [item] => (DEFAULT_KEYCHAIN_SERVICE, *item),
        [svc, acct] => (*svc, *acct),
        _ => {
            return Err(KeychainError::InvalidUri(
                "expected keychain://<item> or keychain://<service>/<account>".into(),
            ));
        }
    };

    Ok(Some(KeychainRef::new(service, account)?))
}

/// Validates that a secret value can be safely passed as a Unix environment variable
/// (rejects interior NUL bytes without ever including the credential in errors).
pub fn validate_keychain_secret_value(value: &SecretString) -> KeychainResult<()> {
    if value.expose_secret().as_bytes().contains(&0) {
        return Err(KeychainError::InvalidUri(
            "secret value must not contain interior NUL bytes (Unix environment values cannot contain NUL)"
                .to_string(),
        ));
    }
    Ok(())
}

pub fn validate_service_name(service: &str) -> KeychainResult<()> {
    validate_keychain_segment(service, "service")
}

fn validate_keychain_segment(seg: &str, label: &str) -> KeychainResult<()> {
    if seg.is_empty() {
        return Err(KeychainError::InvalidUri(format!(
            "empty keychain {label} segment"
        )));
    }
    if seg.len() > MAX_KEYCHAIN_URI_LEN {
        return Err(KeychainError::InvalidUri(format!(
            "keychain {label} exceeds maximum length"
        )));
    }
    if seg == "." || seg.contains("..") {
        return Err(KeychainError::InvalidUri(format!(
            "keychain {label} must not contain path traversal segments"
        )));
    }
    if seg.contains('/') || seg.contains('\\') {
        return Err(KeychainError::InvalidUri(format!(
            "keychain {label} must not contain path separators"
        )));
    }
    if seg.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(KeychainError::InvalidUri(format!(
            "keychain {label} must not contain whitespace or control characters"
        )));
    }
    Ok(())
}

type OSStatus = i32;
type CFIndex = isize;
type CFTypeRef = *const c_void;
type CFAllocatorRef = *const c_void;
type CFBooleanRef = *const c_void;
type CFDictionaryRef = *const c_void;
type CFDataRef = *const c_void;
type CFStringRef = *const c_void;
type CFArrayRef = *const c_void;

#[repr(C)]
#[derive(Clone, Copy)]
struct CFRange {
    location: CFIndex,
    length: CFIndex,
}

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFAllocatorDefault: CFAllocatorRef;
    static kCFBooleanTrue: CFBooleanRef;
    static kCFTypeDictionaryKeyCallBacks: c_void;
    static kCFTypeDictionaryValueCallBacks: c_void;

    fn CFDataCreate(allocator: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
    fn CFDataGetLength(the_data: CFDataRef) -> CFIndex;
    fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
    fn CFDataGetTypeID() -> usize;

    fn CFStringCreateWithBytes(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        num_bytes: CFIndex,
        encoding: u32,
        is_external_representation: u8,
    ) -> CFStringRef;
    fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
    fn CFStringGetBytes(
        the_string: CFStringRef,
        range: CFRange,
        encoding: u32,
        loss_byte: u8,
        is_external_representation: u8,
        buffer: *mut u8,
        max_buf_len: CFIndex,
        used_buf_len: *mut CFIndex,
    ) -> CFIndex;
    fn CFStringGetTypeID() -> usize;

    fn CFDictionaryCreate(
        allocator: CFAllocatorRef,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: CFIndex,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> CFDictionaryRef;
    fn CFDictionaryGetValue(dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
    fn CFDictionaryGetTypeID() -> usize;

    fn CFArrayGetCount(the_array: CFArrayRef) -> CFIndex;
    fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: CFIndex) -> *const c_void;
    fn CFArrayGetTypeID() -> usize;

    fn CFGetTypeID(cf: CFTypeRef) -> usize;
    fn CFRelease(cf: CFTypeRef);
}

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecClass: CFStringRef;
    static kSecClassGenericPassword: CFStringRef;
    static kSecAttrService: CFStringRef;
    static kSecAttrAccount: CFStringRef;
    static kSecValueData: CFStringRef;
    static kSecReturnData: CFStringRef;
    static kSecReturnAttributes: CFStringRef;
    static kSecMatchLimit: CFStringRef;
    static kSecMatchLimitOne: CFStringRef;
    static kSecMatchLimitAll: CFStringRef;
    static kSecUseAuthenticationUI: CFStringRef;
    static kSecUseAuthenticationUIFail: CFStringRef;

    fn SecItemCopyMatching(query: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecItemAdd(attributes: CFDictionaryRef, result: *mut CFTypeRef) -> OSStatus;
    fn SecItemUpdate(query: CFDictionaryRef, attributes_to_update: CFDictionaryRef) -> OSStatus;
    fn SecItemDelete(query: CFDictionaryRef) -> OSStatus;
}

struct CfGuard(CFTypeRef);

impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) };
        }
    }
}

fn map_os_status(op: &'static str, status: OSStatus, kref: &KeychainRef) -> KeychainError {
    match status {
        ERR_SEC_INTERACTION_NOT_ALLOWED => KeychainError::Locked { os_status: status },
        ERR_SEC_ITEM_NOT_FOUND => KeychainError::NotFound {
            service: kref.service.clone(),
            account: kref.account.clone(),
        },
        _ => KeychainError::Unavailable {
            op,
            os_status: status,
        },
    }
}

fn map_os_status_service(op: &'static str, status: OSStatus) -> KeychainError {
    match status {
        ERR_SEC_INTERACTION_NOT_ALLOWED => KeychainError::Locked { os_status: status },
        _ => KeychainError::Unavailable {
            op,
            os_status: status,
        },
    }
}

unsafe fn create_cf_string(s: &str, op: &'static str) -> KeychainResult<CfGuard> {
    let ptr = CFStringCreateWithBytes(
        kCFAllocatorDefault,
        if s.is_empty() {
            ptr::null()
        } else {
            s.as_ptr()
        },
        s.len() as CFIndex,
        K_CF_STRING_ENCODING_UTF8,
        0,
    );
    if ptr.is_null() {
        return Err(KeychainError::Unavailable { op, os_status: -1 });
    }
    Ok(CfGuard(ptr))
}

unsafe fn create_cf_data(bytes: &[u8], op: &'static str) -> KeychainResult<CfGuard> {
    let ptr = CFDataCreate(
        kCFAllocatorDefault,
        if bytes.is_empty() {
            ptr::null()
        } else {
            bytes.as_ptr()
        },
        bytes.len() as CFIndex,
    );
    if ptr.is_null() {
        return Err(KeychainError::Unavailable { op, os_status: -1 });
    }
    Ok(CfGuard(ptr))
}

unsafe fn create_cf_dict(
    keys: &[*const c_void],
    vals: &[*const c_void],
    op: &'static str,
) -> KeychainResult<CfGuard> {
    debug_assert_eq!(keys.len(), vals.len());
    let dict = CFDictionaryCreate(
        kCFAllocatorDefault,
        keys.as_ptr(),
        vals.as_ptr(),
        keys.len() as CFIndex,
        &kCFTypeDictionaryKeyCallBacks as *const c_void,
        &kCFTypeDictionaryValueCallBacks as *const c_void,
    );
    if dict.is_null() {
        return Err(KeychainError::Unavailable { op, os_status: -1 });
    }
    Ok(CfGuard(dict))
}

/// Copies a complete `CFStringRef` as UTF-8 using explicit byte length (`CFStringGetBytes`),
/// preserving interior NUL (`\0`) bytes instead of truncating at C-string terminators.
unsafe fn cfstring_to_string_lossless(cf_str: CFStringRef) -> Option<String> {
    if cf_str.is_null() {
        return None;
    }
    let len = CFStringGetLength(cf_str);
    if len < 0 {
        return None;
    }
    if len == 0 {
        return Some(String::new());
    }
    let range = CFRange {
        location: 0,
        length: len,
    };
    let mut used_len: CFIndex = 0;
    let converted = CFStringGetBytes(
        cf_str,
        range,
        K_CF_STRING_ENCODING_UTF8,
        0,
        0,
        ptr::null_mut(),
        0,
        &mut used_len,
    );
    if converted != len || used_len < 0 {
        return None;
    }
    let mut buf = vec![0u8; used_len as usize];
    let mut written: CFIndex = 0;
    let converted2 = CFStringGetBytes(
        cf_str,
        range,
        K_CF_STRING_ENCODING_UTF8,
        0,
        0,
        buf.as_mut_ptr(),
        used_len,
        &mut written,
    );
    if converted2 != len || written != used_len {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Copies a `CFDataRef` using explicit byte length (`CFDataGetLength`), preserving any interior
/// NUL (`\0`) bytes so account validation rejects them instead of truncating.
unsafe fn cfdata_to_string_lossless(data_ref: CFDataRef) -> Option<String> {
    if data_ref.is_null() {
        return None;
    }
    let len = CFDataGetLength(data_ref);
    if len < 0 {
        return None;
    }
    if len == 0 {
        return Some(String::new());
    }
    let byte_ptr = CFDataGetBytePtr(data_ref);
    if byte_ptr.is_null() {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    ptr::copy_nonoverlapping(byte_ptr, buf.as_mut_ptr(), len as usize);
    String::from_utf8(buf).ok()
}

unsafe fn dict_get_cfstring(dict: CFDictionaryRef, key: CFStringRef) -> Option<String> {
    let val = CFDictionaryGetValue(dict, key);
    if val.is_null() {
        return None;
    }
    let tid = CFGetTypeID(val);
    if tid == CFStringGetTypeID() {
        cfstring_to_string_lossless(val as CFStringRef)
    } else if tid == CFDataGetTypeID() {
        cfdata_to_string_lossless(val as CFDataRef)
    } else {
        None
    }
}

/// Reads a generic-password secret directly from macOS Keychain via `SecItemCopyMatching`
/// with `kSecUseAuthenticationUI = kSecUseAuthenticationUIFail` (zero subprocesses, never
/// blocks headless callers on modal authentication prompts).
pub fn read_secret(kref: &KeychainRef) -> KeychainResult<SecretString> {
    validate_keychain_segment(&kref.service, "service")?;
    validate_keychain_segment(&kref.account, "account")?;

    unsafe {
        let cf_service = create_cf_string(&kref.service, "SecItemCopyMatching")?;
        let cf_account = create_cf_string(&kref.account, "SecItemCopyMatching")?;

        let keys = [
            kSecClass,
            kSecAttrService,
            kSecAttrAccount,
            kSecReturnData,
            kSecMatchLimit,
            kSecUseAuthenticationUI,
        ];
        let vals = [
            kSecClassGenericPassword,
            cf_service.0,
            cf_account.0,
            kCFBooleanTrue,
            kSecMatchLimitOne,
            kSecUseAuthenticationUIFail,
        ];
        let query = create_cf_dict(&keys, &vals, "SecItemCopyMatching")?;

        let mut result: CFTypeRef = ptr::null();
        let status = SecItemCopyMatching(query.0, &mut result);
        let _result_guard = CfGuard(result);

        if status != ERR_SEC_SUCCESS {
            return Err(map_os_status("SecItemCopyMatching", status, kref));
        }
        if result.is_null() || CFGetTypeID(result) != CFDataGetTypeID() {
            return Err(KeychainError::Unavailable {
                op: "SecItemCopyMatching",
                os_status: -1,
            });
        }

        let data_ref = result as CFDataRef;
        let len = CFDataGetLength(data_ref);
        if len < 0 {
            return Err(KeychainError::Unavailable {
                op: "CFDataGetLength",
                os_status: -1,
            });
        }
        if len == 0 {
            return Ok(SecretString::from(String::new()));
        }

        let byte_ptr = CFDataGetBytePtr(data_ref);
        if byte_ptr.is_null() {
            return Err(KeychainError::Unavailable {
                op: "CFDataGetBytePtr",
                os_status: -1,
            });
        }

        let mut tmp_buf = vec![0u8; len as usize];
        ptr::copy_nonoverlapping(byte_ptr, tmp_buf.as_mut_ptr(), len as usize);

        match String::from_utf8(tmp_buf) {
            Ok(mut secret_str) => {
                if secret_str.as_bytes().contains(&0) {
                    secret_str.zeroize();
                    return Err(KeychainError::InvalidUri(format!(
                        "keychain item data for '{}/{}' contains interior NUL bytes (cannot be passed as a Unix environment value)",
                        kref.service, kref.account
                    )));
                }
                // `tmp_buf` had exact capacity == len, so moving into `SecretString` transfers
                // ownership cleanly; zeroize the placeholder if anything remained.
                let secret = SecretString::from(std::mem::take(&mut secret_str));
                secret_str.zeroize();
                Ok(secret)
            }
            Err(err) => {
                let mut bad = err.into_bytes();
                bad.zeroize();
                Err(KeychainError::InvalidUtf8 {
                    service: kref.service.clone(),
                    account: kref.account.clone(),
                })
            }
        }
    }
}

/// Inserts or updates a generic-password secret directly in macOS Keychain via
/// `SecItemAdd`, falling back to `SecItemUpdate` on `errSecDuplicateItem` (`-25299`).
pub fn set_secret(kref: &KeychainRef, value: &SecretString) -> KeychainResult<()> {
    validate_keychain_segment(&kref.service, "service")?;
    validate_keychain_segment(&kref.account, "account")?;
    validate_keychain_secret_value(value)?;

    unsafe {
        let cf_service = create_cf_string(&kref.service, "SecItemAdd")?;
        let cf_account = create_cf_string(&kref.account, "SecItemAdd")?;
        let cf_data = create_cf_data(value.expose_secret().as_bytes(), "SecItemAdd")?;

        let add_keys = [kSecClass, kSecAttrService, kSecAttrAccount, kSecValueData];
        let add_vals = [
            kSecClassGenericPassword,
            cf_service.0,
            cf_account.0,
            cf_data.0,
        ];
        let add_dict = create_cf_dict(&add_keys, &add_vals, "SecItemAdd")?;

        let status = SecItemAdd(add_dict.0, ptr::null_mut());
        if status == ERR_SEC_SUCCESS {
            return Ok(());
        }
        if status == ERR_SEC_DUPLICATE_ITEM {
            let query_keys = [kSecClass, kSecAttrService, kSecAttrAccount];
            let query_vals = [kSecClassGenericPassword, cf_service.0, cf_account.0];
            let query = create_cf_dict(&query_keys, &query_vals, "SecItemUpdate")?;

            let upd_keys = [kSecValueData];
            let upd_vals = [cf_data.0];
            let upd_dict = create_cf_dict(&upd_keys, &upd_vals, "SecItemUpdate")?;

            let upd_status = SecItemUpdate(query.0, upd_dict.0);
            if upd_status == ERR_SEC_SUCCESS {
                return Ok(());
            }
            return Err(map_os_status("SecItemUpdate", upd_status, kref));
        }

        Err(map_os_status("SecItemAdd", status, kref))
    }
}

/// Deletes a generic-password item from macOS Keychain via `SecItemDelete`.
/// Returns `Ok(true)` if an item was deleted, or `Ok(false)` if not found.
pub fn delete_secret(kref: &KeychainRef) -> KeychainResult<bool> {
    validate_keychain_segment(&kref.service, "service")?;
    validate_keychain_segment(&kref.account, "account")?;

    unsafe {
        let cf_service = create_cf_string(&kref.service, "SecItemDelete")?;
        let cf_account = create_cf_string(&kref.account, "SecItemDelete")?;

        let keys = [kSecClass, kSecAttrService, kSecAttrAccount];
        let vals = [kSecClassGenericPassword, cf_service.0, cf_account.0];
        let query = create_cf_dict(&keys, &vals, "SecItemDelete")?;

        let status = SecItemDelete(query.0);
        match status {
            ERR_SEC_SUCCESS => Ok(true),
            ERR_SEC_ITEM_NOT_FOUND => Ok(false),
            _ => Err(map_os_status("SecItemDelete", status, kref)),
        }
    }
}

/// Lists sorted account names stored under `service` via `SecItemCopyMatching`
/// using `kSecReturnAttributes = kCFBooleanTrue` and `kSecMatchLimit = kSecMatchLimitAll`.
/// NEVER requests `kSecReturnData` — secret payloads are never fetched or materialized.
pub fn list_accounts(service: &str) -> KeychainResult<Vec<String>> {
    validate_service_name(service)?;

    unsafe {
        let cf_service = create_cf_string(service, "SecItemCopyMatching")?;

        let keys = [
            kSecClass,
            kSecAttrService,
            kSecReturnAttributes,
            kSecMatchLimit,
            kSecUseAuthenticationUI,
        ];
        let vals = [
            kSecClassGenericPassword,
            cf_service.0,
            kCFBooleanTrue,
            kSecMatchLimitAll,
            kSecUseAuthenticationUIFail,
        ];
        let query = create_cf_dict(&keys, &vals, "SecItemCopyMatching")?;

        let mut result: CFTypeRef = ptr::null();
        let status = SecItemCopyMatching(query.0, &mut result);
        let _result_guard = CfGuard(result);

        if status == ERR_SEC_ITEM_NOT_FOUND {
            return Ok(Vec::new());
        }
        if status != ERR_SEC_SUCCESS {
            return Err(map_os_status_service("SecItemCopyMatching", status));
        }
        if result.is_null() {
            return Ok(Vec::new());
        }

        let mut accounts = BTreeSet::new();
        let type_id = CFGetTypeID(result);
        if type_id == CFArrayGetTypeID() {
            let arr = result as CFArrayRef;
            let count = CFArrayGetCount(arr);
            for i in 0..count {
                let elem = CFArrayGetValueAtIndex(arr, i);
                if !elem.is_null() && CFGetTypeID(elem) == CFDictionaryGetTypeID() {
                    if let Some(acct) = dict_get_cfstring(elem as CFDictionaryRef, kSecAttrAccount)
                    {
                        accounts.insert(acct);
                    }
                }
            }
        } else if type_id == CFDictionaryGetTypeID() {
            if let Some(acct) = dict_get_cfstring(result as CFDictionaryRef, kSecAttrAccount) {
                accounts.insert(acct);
            }
        }

        Ok(accounts.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_keychain_uri_valid_shorthand_and_explicit() {
        assert_eq!(parse_keychain_uri("plain-value").unwrap(), None);
        assert_eq!(parse_keychain_uri("https://example.com").unwrap(), None);
        assert_eq!(parse_keychain_uri("").unwrap(), None);

        let short = parse_keychain_uri("keychain://github_token")
            .unwrap()
            .expect("shorthand keychain ref");
        assert_eq!(short.service, DEFAULT_KEYCHAIN_SERVICE);
        assert_eq!(short.account, "github_token");
        assert_eq!(
            short.format_keychain_uri(),
            "keychain://dev.mcppulse.secrets/github_token"
        );
        assert_eq!(
            parse_keychain_uri(&short.format_keychain_uri()).unwrap(),
            Some(short)
        );

        let explicit = parse_keychain_uri("keychain://com.acme.mcp/prod_api-key.1")
            .unwrap()
            .expect("explicit keychain ref");
        assert_eq!(explicit.service, "com.acme.mcp");
        assert_eq!(explicit.account, "prod_api-key.1");
        assert_eq!(
            explicit.format_keychain_uri(),
            "keychain://com.acme.mcp/prod_api-key.1"
        );
    }

    #[test]
    fn test_parse_keychain_uri_rejects_malformed_inputs() {
        let long_item = format!("keychain://{}", "a".repeat(250));
        let invalid_cases = [
            "keychain://",
            "keychain:///",
            "keychain://svc/",
            "keychain:///acct",
            "keychain://svc/acct/extra",
            "keychain://has space",
            "keychain://svc/has\ttab",
            "keychain://svc/has\nnewline",
            "keychain://svc/has\x00nul",
            "keychain://..",
            "keychain://svc/..",
            "keychain://../acct",
            "keychain://svc/foo..bar",
            "keychain://.",
            "keychain://svc/.",
            "keychain://svc\\bad",
            long_item.as_str(),
        ];

        for raw in invalid_cases {
            let res = parse_keychain_uri(raw);
            assert!(
                matches!(res, Err(KeychainError::InvalidUri(_))),
                "expected InvalidUri for {raw:?}, got {res:?}"
            );
        }
    }

    #[test]
    fn test_os_status_mapping_locked_not_found_and_core_error_conversion() {
        let kref = KeychainRef::with_default_service("demo_token").unwrap();

        let locked = map_os_status(
            "SecItemCopyMatching",
            ERR_SEC_INTERACTION_NOT_ALLOWED,
            &kref,
        );
        assert!(locked.is_locked());
        assert_eq!(
            locked,
            KeychainError::Locked {
                os_status: ERR_SEC_INTERACTION_NOT_ALLOWED
            }
        );
        let core_locked: CoreError = locked.into();
        let msg = core_locked.to_string();
        assert!(msg.contains("ERR_KEYCHAIN_LOCKED"));
        assert!(msg.contains("-25308"));

        let not_found = map_os_status("SecItemCopyMatching", ERR_SEC_ITEM_NOT_FOUND, &kref);
        assert!(not_found.is_not_found());
        assert_eq!(
            not_found,
            KeychainError::NotFound {
                service: DEFAULT_KEYCHAIN_SERVICE.into(),
                account: "demo_token".into(),
            }
        );

        let unavailable = map_os_status("SecItemCopyMatching", ERR_SEC_NOT_AVAILABLE, &kref);
        assert!(unavailable.is_unavailable());
        let core_unavail: CoreError = unavailable.into();
        assert!(core_unavail
            .to_string()
            .contains("ERR_KEYCHAIN_UNAVAILABLE"));
    }

    #[test]
    fn test_read_and_list_nonexistent_service_without_mutating_user_keychain() {
        // Read-only lookup on an ephemeral nonexistent service verifies real Security.framework
        // linkage and CFRelease safety without writing anything into the user's login Keychain.
        let svc = format!("dev.mcppulse.nonexistent.unit.{}", std::process::id());
        let kref = KeychainRef::new(&svc, "no_such_item").unwrap();

        let read_res = read_secret(&kref);
        assert!(
            matches!(
                read_res,
                Err(KeychainError::NotFound { .. }
                    | KeychainError::Locked { .. }
                    | KeychainError::Unavailable {
                        os_status: ERR_SEC_NO_SUCH_KEYCHAIN | ERR_SEC_NOT_AVAILABLE,
                        ..
                    })
            ),
            "unexpected read_secret result for nonexistent item: {read_res:?}"
        );

        let list_res = list_accounts(&svc);
        assert!(
            matches!(list_res, Ok(ref v) if v.is_empty())
                || matches!(
                    list_res,
                    Err(KeychainError::Locked { .. }
                        | KeychainError::Unavailable {
                            os_status: ERR_SEC_NO_SUCH_KEYCHAIN | ERR_SEC_NOT_AVAILABLE,
                            ..
                        })
                ),
            "unexpected list_accounts result for nonexistent service: {list_res:?}"
        );
    }

    #[test]
    fn test_parse_keychain_uri_enforces_canonical_len_after_default_service_expansion() {
        // Shorthand URI raw len = 11 + 230 = 241 <= 256,
        // but canonical URI `keychain://dev.mcppulse.secrets/<230>` is 262 > 256 -> MUST reject!
        let overlong_shorthand = format!("keychain://{}", "a".repeat(230));
        assert!(overlong_shorthand.len() <= MAX_KEYCHAIN_URI_LEN);
        let res = parse_keychain_uri(&overlong_shorthand);
        assert!(
            matches!(res, Err(KeychainError::InvalidUri(_))),
            "expected canonical URI length rejection for shorthand, got {res:?}"
        );

        // Exact max canonical length shorthand MUST succeed and round-trip cleanly.
        let max_acct_len =
            MAX_KEYCHAIN_URI_LEN - KEYCHAIN_URI_PREFIX.len() - DEFAULT_KEYCHAIN_SERVICE.len() - 1;
        let max_shorthand = format!("keychain://{}", "b".repeat(max_acct_len));
        let parsed = parse_keychain_uri(&max_shorthand)
            .unwrap()
            .expect("max-valid shorthand");
        assert_eq!(parsed.format_keychain_uri().len(), MAX_KEYCHAIN_URI_LEN);
        assert_eq!(
            parse_keychain_uri(&parsed.format_keychain_uri()).unwrap(),
            Some(parsed)
        );
    }

    #[test]
    fn test_set_secret_and_validator_reject_interior_nul_without_leaking_value() {
        let kref = KeychainRef::with_default_service("nul_check_item").unwrap();
        let secret_with_nul = SecretString::from("super_secret_part1\0part2_secret".to_string());

        let val_err = validate_keychain_secret_value(&secret_with_nul).unwrap_err();
        assert!(matches!(val_err, KeychainError::InvalidUri(_)));
        let val_msg = val_err.to_string();
        assert!(val_msg.contains("NUL"));
        assert!(!val_msg.contains("super_secret_part1"));
        assert!(!val_msg.contains("part2_secret"));

        // `set_secret` rejects BEFORE touching macOS Security.framework FFI!
        let set_err = set_secret(&kref, &secret_with_nul).unwrap_err();
        assert!(matches!(set_err, KeychainError::InvalidUri(_)));
        assert!(!set_err.to_string().contains("super_secret_part1"));

        // Valid secret without NUL passes validation.
        assert!(
            validate_keychain_secret_value(&SecretString::from("line1\nline2".to_string())).is_ok()
        );
    }

    #[test]
    fn test_cfstring_and_cfdata_preserve_interior_nul_before_account_validation() {
        let raw_with_nul = "prefix\0suffix";
        unsafe {
            let cf_str = create_cf_string(raw_with_nul, "test").unwrap();
            let extracted_str = cfstring_to_string_lossless(cf_str.0 as CFStringRef).unwrap();
            assert_eq!(extracted_str, raw_with_nul);
            assert!(matches!(
                KeychainRef::new(DEFAULT_KEYCHAIN_SERVICE, &extracted_str),
                Err(KeychainError::InvalidUri(_))
            ));

            let cf_data = create_cf_data(raw_with_nul.as_bytes(), "test").unwrap();
            let extracted_data = cfdata_to_string_lossless(cf_data.0 as CFDataRef).unwrap();
            assert_eq!(extracted_data, raw_with_nul);
            assert!(matches!(
                KeychainRef::new(DEFAULT_KEYCHAIN_SERVICE, &extracted_data),
                Err(KeychainError::InvalidUri(_))
            ));
        }
    }
}

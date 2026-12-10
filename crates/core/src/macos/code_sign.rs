use std::ffi::{c_void, CStr};
use std::ptr;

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
type SecCodeRef = *const c_void;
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

    fn SecCodeCopyGuestWithAttributes(
        host: SecCodeRef,
        attributes: CFDictionaryRef,
        flags: SecCSFlags,
        guest: *mut SecCodeRef,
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

pub fn verify_peer_audit_token(
    token: PeerAuditToken,
    expected_bundle_id: &str,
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

        let valid_status = SecCodeCheckValidity(guest, K_SEC_CS_DEFAULT_FLAGS, ptr::null());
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
    Some(CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned())
}

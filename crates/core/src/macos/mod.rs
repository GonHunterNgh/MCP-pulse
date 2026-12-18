pub mod bundle;
pub mod code_sign;
pub mod fd_probe;
pub mod foreground;
pub mod keychain;
pub mod port_probe;
pub mod proc_collect;
pub mod spawn;
pub mod sys_memory;

/// Safely converts a fixed-size kernel `c_char` buffer into a Rust `String`,
/// scanning at most `buf.len()` bytes and stopping at the first NUL byte.
/// Never reads past `buf.len()` even if no NUL terminator is present (`NEW-01`).
pub fn c_char_array_to_string(buf: &[libc::c_char]) -> String {
    let bytes: &[u8] = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len()) };
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..len]).into_owned()
}

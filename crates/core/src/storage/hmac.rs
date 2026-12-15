use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;

use crate::fs_sync::{full_fsync_dir, full_fsync_file};
use crate::{CoreError, Result};

type HmacSha256 = Hmac<Sha256>;

pub const DOMAIN_IDENTITY: &[u8] = b"mcpp.v5.id\0";
pub const DOMAIN_CONFIG: &[u8] = b"mcpp.v5.cfg\0";
pub const DOMAIN_ARGS: &[u8] = b"mcpp.v5.args\0";
pub const DOMAIN_MANIFEST: &[u8] = b"mcpp.v5.manifest\0";
pub const DOMAIN_MANIFEST_ROW: &[u8] = b"mcpp.v5.manifest_row\0";

static HMAC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CwdState {
    Known(String),
    Global,
    Unknown,
}

#[derive(Clone, PartialEq, Eq)]
pub struct HmacKey(pub [u8; 32]);

impl std::fmt::Debug for HmacKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("HmacKey").field(&"[REDACTED]").finish()
    }
}

impl HmacKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn load_or_create(path: &Path) -> Result<Self> {
        Ok(Self(load_or_create_hmac_key(path)?))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn hmac_identity(
        &self,
        exe: &str,
        args: &[String],
        cwd_state: &CwdState,
        env_pairs: &[(String, String)],
    ) -> String {
        hmac_identity(&self.0, exe, args, cwd_state, env_pairs)
    }

    pub fn hmac_config(
        &self,
        client: &str,
        server_name: &str,
        command: Option<&str>,
        args: &[String],
        env_pairs: &[(String, String)],
        extra_jcs: Option<&Value>,
    ) -> Result<String> {
        hmac_config(
            &self.0,
            client,
            server_name,
            command,
            args,
            env_pairs,
            extra_jcs,
        )
    }

    pub fn hmac_args(&self, args: &[String]) -> String {
        hmac_args(&self.0, args)
    }
}

/// Loads or atomically creates a dedicated `0600` 32-byte random key at `path` (`SPEC_V2_3.md §4.1`).
/// Uses `O_NOFOLLOW` on open and `O_CREAT | O_EXCL | O_NOFOLLOW` + `hard_link` on creation so
/// concurrent callers never truncate, overwrite, or follow symlinks.
pub fn load_or_create_hmac_key(path: &Path) -> Result<[u8; 32]> {
    if let Some(key) = try_read_existing_hmac_key(path)? {
        return Ok(key);
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| CoreError::Syscall {
        op: "getrandom",
        detail: e.to_string(),
    })?;

    let seq = HMAC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".hmac.key.tmp.{}.{seq}", std::process::id()));
    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(&tmp_path)?;
    if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) } == -1 {
        let err = io::Error::last_os_error();
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    if let Err(e) = tmp_file
        .write_all(&key)
        .and_then(|_| full_fsync_file(&tmp_file))
    {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    drop(tmp_file);

    match fs::hard_link(&tmp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp_path);
            full_fsync_dir(parent)?;
            Ok(key)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp_path);
            try_read_existing_hmac_key(path)?.ok_or_else(|| {
                CoreError::InvalidState(format!(
                    "hmac.key race at {} disappeared before read",
                    path.display()
                ))
            })
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e.into())
        }
    }
}

fn try_read_existing_hmac_key(path: &Path) -> Result<Option<[u8; 32]>> {
    let file_res = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path);
    let mut file: File = match file_res {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(CoreError::UnsafeDirectory(path.display().to_string()));
        }
        Err(e) => return Err(e.into()),
    };

    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CoreError::UnsafeDirectory(path.display().to_string()));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 && unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } == -1 {
        return Err(io::Error::last_os_error().into());
    }
    let expected_uid = unsafe { libc::geteuid() };
    if meta.uid() != expected_uid {
        return Err(CoreError::UnsafeDirectory(path.display().to_string()));
    }

    let mut bytes = Vec::with_capacity(33);
    file.read_to_end(&mut bytes)?;
    if bytes.len() != 32 {
        return Err(CoreError::InvalidState(format!(
            "invalid hmac.key length {} at {}",
            bytes.len(),
            path.display()
        )));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(Some(key))
}

fn update_len_prefixed(mac: &mut HmacSha256, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    mac.update(&len.to_be_bytes());
    mac.update(bytes);
}

fn update_str_slice(mac: &mut HmacSha256, items: &[String]) {
    let count = u32::try_from(items.len()).unwrap_or(u32::MAX);
    mac.update(&count.to_be_bytes());
    for item in items {
        update_len_prefixed(mac, item.as_bytes());
    }
}

fn update_deduped_env(mac: &mut HmacSha256, env_pairs: &[(String, String)]) {
    // Last-wins dedup sorted lexicographically by key (`SPEC_V2_3.md §4.1`).
    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    for (k, v) in env_pairs {
        map.insert(k.as_str(), v.as_str());
    }
    let count = u32::try_from(map.len()).unwrap_or(u32::MAX);
    mac.update(&count.to_be_bytes());
    for (k, v) in map {
        update_len_prefixed(mac, k.as_bytes());
        update_len_prefixed(mac, v.as_bytes());
    }
}

pub fn hmac_domain_parts(key: &[u8; 32], domain: &[u8], parts: &[&[u8]]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(domain);
    let count = u32::try_from(parts.len()).unwrap_or(u32::MAX);
    mac.update(&count.to_be_bytes());
    for part in parts {
        update_len_prefixed(&mut mac, part);
    }
    hex::encode(mac.finalize().into_bytes())
}

pub fn hmac_identity(
    key: &[u8; 32],
    exe: &str,
    args: &[String],
    cwd_state: &CwdState,
    env_pairs: &[(String, String)],
) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(DOMAIN_IDENTITY);
    update_len_prefixed(&mut mac, exe.as_bytes());
    update_str_slice(&mut mac, args);
    match cwd_state {
        CwdState::Unknown => mac.update(&[0x00]),
        CwdState::Global => mac.update(&[0x01]),
        CwdState::Known(path) => {
            mac.update(&[0x02]);
            update_len_prefixed(&mut mac, path.as_bytes());
        }
    }
    update_deduped_env(&mut mac, env_pairs);
    hex::encode(mac.finalize().into_bytes())
}

pub fn hmac_config(
    key: &[u8; 32],
    client: &str,
    server_name: &str,
    command: Option<&str>,
    args: &[String],
    env_pairs: &[(String, String)],
    extra_jcs: Option<&Value>,
) -> Result<String> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(DOMAIN_CONFIG);
    update_len_prefixed(&mut mac, client.as_bytes());
    update_len_prefixed(&mut mac, server_name.as_bytes());
    match command {
        Some(cmd) => {
            mac.update(&[0x01]);
            update_len_prefixed(&mut mac, cmd.as_bytes());
        }
        None => mac.update(&[0x00]),
    }
    update_str_slice(&mut mac, args);
    update_deduped_env(&mut mac, env_pairs);
    match extra_jcs {
        Some(val) => {
            let jcs = canonicalize_json_jcs(val)?;
            mac.update(&[0x01]);
            update_len_prefixed(&mut mac, jcs.as_bytes());
        }
        None => mac.update(&[0x00]),
    }
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn hmac_args(key: &[u8; 32], args: &[String]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(DOMAIN_ARGS);
    update_str_slice(&mut mac, args);
    hex::encode(mac.finalize().into_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn hmac_manifest(
    key: &[u8; 32],
    server_id: &str,
    config_hmac: &str,
    binary_sha256: &str,
    protocol_version: &str,
    client_caps: &Value,
    cwd_hash: &str,
    roots_hash: &str,
    client_info: &Value,
) -> Result<String> {
    let caps_jcs = canonicalize_json_jcs(client_caps)?;
    let info_jcs = canonicalize_json_jcs(client_info)?;
    Ok(hmac_domain_parts(
        key,
        DOMAIN_MANIFEST,
        &[
            server_id.as_bytes(),
            config_hmac.as_bytes(),
            binary_sha256.as_bytes(),
            protocol_version.as_bytes(),
            caps_jcs.as_bytes(),
            cwd_hash.as_bytes(),
            roots_hash.as_bytes(),
            info_jcs.as_bytes(),
        ],
    ))
}

pub fn hmac_manifest_row(key: &[u8; 32], fields: &[&str]) -> String {
    let parts: Vec<&[u8]> = fields.iter().map(|s| s.as_bytes()).collect();
    hmac_domain_parts(key, DOMAIN_MANIFEST_ROW, &parts)
}

/// Canonicalizes a `serde_json::Value` according to RFC 8785 (JSON Canonicalization Scheme):
/// - Object keys sorted by UTF-16 code-unit order
/// - Preserves unknown fields verbatim
/// - Normalizes `-0.0` -> `0` and integral finite floats without trailing `.0`
/// - Zero whitespace between tokens
pub fn canonicalize_json_jcs(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_jcs_value(value, &mut out)?;
    Ok(out)
}

fn write_jcs_value(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(CoreError::InvalidState(
                        "non-finite JSON float cannot be JCS-canonicalized".into(),
                    ));
                }
                if f == 0.0 {
                    out.push('0');
                } else if f.fract() == 0.0 && f.abs() < 1e21 {
                    out.push_str(&format!("{f:.0}"));
                } else {
                    let s = serde_json::to_string(n)?;
                    let trimmed = s.strip_suffix(".0").unwrap_or(&s);
                    out.push_str(trimmed);
                }
            } else {
                out.push_str(&serde_json::to_string(n)?);
            }
        }
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s)?);
        }
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k)?);
                out.push(':');
                write_jcs_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn test_hmac_canonical_length_prefix_no_boundary_collision() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("hmac.key");
        let key = load_or_create_hmac_key(&key_path).unwrap();
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // Re-loading returns identical key
        assert_eq!(load_or_create_hmac_key(&key_path).unwrap(), key);

        // Length-prefixed args prevent boundary collisions
        let args_a = vec!["ab".to_string(), "c".to_string()];
        let args_b = vec!["a".to_string(), "bc".to_string()];
        assert_ne!(hmac_args(&key, &args_a), hmac_args(&key, &args_b));
        assert_ne!(
            hmac_args(&key, &["abc".to_string()]),
            hmac_args(&key, &args_a)
        );

        // Domain separation prevents cross-domain collision for identical payloads
        assert_ne!(
            hmac_domain_parts(&key, DOMAIN_IDENTITY, &[b"foo"]),
            hmac_domain_parts(&key, DOMAIN_CONFIG, &[b"foo"])
        );

        // CwdState Unknown != Global != Known("")
        let id_unk = hmac_identity(&key, "/usr/bin/node", &args_a, &CwdState::Unknown, &[]);
        let id_glob = hmac_identity(&key, "/usr/bin/node", &args_a, &CwdState::Global, &[]);
        let id_empty = hmac_identity(
            &key,
            "/usr/bin/node",
            &args_a,
            &CwdState::Known(String::new()),
            &[],
        );
        assert_ne!(id_unk, id_glob);
        assert_ne!(id_glob, id_empty);
        assert_ne!(id_unk, id_empty);

        // Sorted env with last-wins dedup
        let env1 = vec![
            ("A".into(), "1".into()),
            ("B".into(), "2".into()),
            ("A".into(), "9".into()),
        ];
        let env2 = vec![("B".into(), "2".into()), ("A".into(), "9".into())];
        assert_eq!(
            hmac_identity(&key, "/usr/bin/node", &args_a, &CwdState::Global, &env1),
            hmac_identity(&key, "/usr/bin/node", &args_a, &CwdState::Global, &env2)
        );

        // Env key/val concatenation boundary cannot collide
        let env_x = vec![("AB".into(), "C".into())];
        let env_y = vec![("A".into(), "BC".into())];
        assert_ne!(
            hmac_identity(&key, "/usr/bin/node", &[], &CwdState::Global, &env_x),
            hmac_identity(&key, "/usr/bin/node", &[], &CwdState::Global, &env_y)
        );

        // RFC 8785 JCS canonicalization: UTF-16 key sort, -0.0 -> 0, 1.0 -> 1, unknown fields preserved
        let jcs_val = json!({
            "z": -0.0,
            "\u{10000}": 1.0,
            "\u{E000}": 2,
            "extraUnknownField": {"b": true, "a": [1, 2]}
        });
        let jcs = canonicalize_json_jcs(&jcs_val).unwrap();
        // U+10000 in UTF-16 starts with surrogate 0xD800, which sorts BEFORE U+E000!
        assert_eq!(
            jcs,
            r#"{"extraUnknownField":{"a":[1,2],"b":true},"z":0,"\u{10000}":1,"\u{e000}":2}"#
                .replace("\\u{10000}", "\u{10000}")
                .replace("\\u{e000}", "\u{E000}")
        );
    }
}

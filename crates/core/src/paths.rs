use std::ffi::CString;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::{CoreError, Result};

pub const MAX_SUN_PATH_BYTES: usize = 103;
pub const MAX_SERVER_ID_LEN: usize = 128;
pub const TM_EXCLUDE_ATTR: &str = "com.apple.metadata:com_apple_backup_excludeItem";
// Exact binary plist produced by `tmutil addexclusion` on macOS ("com.apple.backupd").
const TM_EXCLUDE_PLIST: &[u8] =
    b"bplist00_\x10\x11com.apple.backupd\x08\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x1c";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub stash_dir: PathBuf,
    pub data_dir: PathBuf,
    pub backups_dir: PathBuf,
    pub audit_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub socket_path: PathBuf,
    pub broker_socket_path: PathBuf,
    pub broker_ctl_socket_path: PathBuf,
    pub lock_path: PathBuf,
    pub broker_lock_path: PathBuf,
    pub journal_path: PathBuf,
    pub state_db_path: PathBuf,
    pub salt_path: PathBuf,
    pub hmac_key_path: PathBuf,
    pub startup_error_path: PathBuf,
    pub settings_path: PathBuf,
    pub profiles_path: PathBuf,
    pub user_profiles_path: PathBuf,
}

pub fn validate_server_id(server_id: &str) -> Result<()> {
    if server_id.is_empty() || server_id.len() > MAX_SERVER_ID_LEN {
        return Err(CoreError::InvalidState(format!(
            "invalid server_id length ({}): must be 1..={MAX_SERVER_ID_LEN}",
            server_id.len()
        )));
    }
    if server_id.starts_with('.')
        || server_id.contains("..")
        || server_id.contains('/')
        || server_id.contains('\\')
    {
        return Err(CoreError::InvalidState(format!(
            "invalid server_id '{server_id}': path traversal or forbidden separator"
        )));
    }
    if !server_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err(CoreError::InvalidState(format!(
            "invalid server_id '{server_id}': only [A-Za-z0-9._-] allowed"
        )));
    }
    Ok(())
}

impl AppPaths {
    pub fn resolve() -> Result<Self> {
        let home = std::env::var_os("HOME").ok_or(CoreError::MissingHome)?;
        if home.is_empty() {
            return Err(CoreError::MissingHome);
        }
        Self::resolve_with_home(Path::new(&home))
    }

    pub fn resolve_with_home(home: &Path) -> Result<Self> {
        let uid = unsafe { libc::getuid() };

        let config_dir = home.join(".config").join("mcp-pulse");
        let stash_dir = config_dir.join("stash");
        let data_dir = home.join(".local").join("share").join("mcp-pulse");
        let backups_dir = data_dir.join("backups");
        let audit_dir = data_dir.join("audit");
        let logs_dir = data_dir.join("logs");
        let epochs_dir = data_dir.join("epochs");
        let manifest_cache_dir = data_dir.join("manifest_cache");

        for dir in [
            &config_dir,
            &stash_dir,
            &data_dir,
            &backups_dir,
            &audit_dir,
            &logs_dir,
            &epochs_dir,
            &manifest_cache_dir,
        ] {
            ensure_secure_dir(dir, uid)?;
        }

        let socket_path = resolve_socket_named(home, &data_dir, uid, "pulse.sock")?;
        let broker_socket_path = resolve_socket_named(home, &data_dir, uid, "broker.sock")?;
        let broker_ctl_socket_path = resolve_socket_named(home, &data_dir, uid, "broker-ctl.sock")?;

        Ok(Self {
            lock_path: data_dir.join("daemon.lock"),
            broker_lock_path: data_dir.join("broker.lock"),
            journal_path: data_dir.join("journal.json"),
            state_db_path: data_dir.join("state.db"),
            salt_path: data_dir.join("fingerprint.salt"),
            hmac_key_path: data_dir.join("hmac.key"),
            startup_error_path: data_dir.join("daemon-startup-error.json"),
            settings_path: config_dir.join("settings.toml"),
            profiles_path: config_dir.join("profiles.toml"),
            user_profiles_path: config_dir.join("user_profiles.toml"),
            config_dir,
            stash_dir,
            data_dir,
            backups_dir,
            audit_dir,
            logs_dir,
            socket_path,
            broker_socket_path,
            broker_ctl_socket_path,
        })
    }

    pub fn manifest_cache_dir(&self) -> PathBuf {
        self.data_dir.join("manifest_cache")
    }

    pub fn manifest_cache_path(&self, server_id: &str) -> Result<PathBuf> {
        self.safe_manifest_cache_path(server_id)
    }

    pub fn safe_manifest_cache_path(&self, server_id: &str) -> Result<PathBuf> {
        validate_server_id(server_id)?;
        let dir = self.manifest_cache_dir();
        let file_name = format!("{server_id}.json");
        let candidate = dir.join(&file_name);

        let rel = candidate
            .strip_prefix(&dir)
            .map_err(|_| CoreError::UnsafeDirectory(candidate.display().to_string()))?;
        let mut comps = rel.components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(name)), None) if name.to_str() == Some(file_name.as_str()) => {}
            _ => return Err(CoreError::UnsafeDirectory(candidate.display().to_string())),
        }

        if dir.exists() {
            let dir_meta = fs::symlink_metadata(&dir)?;
            if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
                return Err(CoreError::UnsafeDirectory(dir.display().to_string()));
            }
            let canon_dir = fs::canonicalize(&dir)?;
            let canon_candidate = if fs::symlink_metadata(&candidate).is_ok() {
                let meta = fs::symlink_metadata(&candidate)?;
                if meta.file_type().is_symlink() {
                    return Err(CoreError::UnsafeDirectory(candidate.display().to_string()));
                }
                fs::canonicalize(&candidate)?
            } else {
                canon_dir.join(&file_name)
            };
            if !canon_candidate.starts_with(&canon_dir) {
                return Err(CoreError::UnsafeDirectory(candidate.display().to_string()));
            }
        }

        Ok(candidate)
    }

    pub fn epochs_dir(&self) -> PathBuf {
        self.data_dir.join("epochs")
    }

    pub fn disable_v2_path(&self) -> PathBuf {
        self.config_dir.join("disable-v2")
    }
}

pub fn home_fallback_hash8(home: &Path) -> String {
    let digest = Sha256::digest(home.as_os_str().as_encoded_bytes());
    hex::encode(digest)[..8].to_string()
}

fn resolve_socket_named(home: &Path, data_dir: &Path, uid: u32, name: &str) -> Result<PathBuf> {
    let primary = data_dir.join(name);
    if primary.as_os_str().as_encoded_bytes().len() <= MAX_SUN_PATH_BYTES {
        return Ok(primary);
    }
    let home_hash8 = home_fallback_hash8(home);
    let fallback_dir = PathBuf::from(format!("/tmp/mcp-pulse-{uid}-{home_hash8}"));
    ensure_secure_dir(&fallback_dir, uid)?;
    let fallback = fallback_dir.join(name);
    let len = fallback.as_os_str().as_encoded_bytes().len();
    if len > MAX_SUN_PATH_BYTES {
        return Err(CoreError::SocketPathTooLong {
            path: fallback.display().to_string(),
            len,
        });
    }
    Ok(fallback)
}

fn ensure_secure_dir(dir: &Path, expected_uid: u32) -> Result<()> {
    fs::create_dir_all(dir)?;
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != expected_uid {
        return Err(CoreError::UnsafeDirectory(dir.display().to_string()));
    }
    fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    apply_tm_exclusion(dir)?;
    Ok(())
}

pub fn apply_tm_exclusion(path: &Path) -> Result<()> {
    let c_path = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| CoreError::UnsafeDirectory(path.display().to_string()))?;
    let c_attr = CString::new(TM_EXCLUDE_ATTR).expect("static attr name");
    let rc = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            c_attr.as_ptr(),
            TM_EXCLUDE_PLIST.as_ptr() as *const libc::c_void,
            TM_EXCLUDE_PLIST.len(),
            0,
            0,
        )
    };
    if rc == -1 {
        return Err(CoreError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_server_id_rejects_path_traversal_and_validates_containment() {
        let tmp = TempDir::new().unwrap();
        let paths = AppPaths::resolve_with_home(tmp.path()).unwrap();

        for bad in [
            "",
            "../etc/passwd",
            "foo/../bar",
            ".hidden",
            "a/b",
            "a\\b",
            "bad id",
            &"a".repeat(129),
        ] {
            assert!(
                validate_server_id(bad).is_err(),
                "expected validate_server_id to reject {bad:?}"
            );
            assert!(paths.manifest_cache_path(bad).is_err());
            assert!(paths.safe_manifest_cache_path(bad).is_err());
        }

        let valid = "antigravity__context7-mcp_v1.0";
        validate_server_id(valid).unwrap();
        let p = paths.safe_manifest_cache_path(valid).unwrap();
        assert_eq!(p, paths.manifest_cache_dir().join(format!("{valid}.json")));
        assert_eq!(paths.hmac_key_path, paths.data_dir.join("hmac.key"));
        assert_eq!(
            paths.startup_error_path,
            paths.data_dir.join("daemon-startup-error.json")
        );
    }

    #[test]
    fn test_fallback_socket_path_hashes_home_dir() {
        let tmp = TempDir::new().unwrap();
        let long_a = tmp.path().join("very_long_home_directory_name_alpha_exceeding_103_bytes_for_unix_domain_socket_path_collision_test");
        let long_b = tmp.path().join("very_long_home_directory_name_bravo_exceeding_103_bytes_for_unix_domain_socket_path_collision_test");
        fs::create_dir_all(&long_a).unwrap();
        fs::create_dir_all(&long_b).unwrap();

        let paths_a = AppPaths::resolve_with_home(&long_a).unwrap();
        let paths_b = AppPaths::resolve_with_home(&long_b).unwrap();

        assert_ne!(paths_a.socket_path, paths_b.socket_path);
        assert_ne!(paths_a.broker_socket_path, paths_b.broker_socket_path);
        assert_ne!(
            paths_a.broker_ctl_socket_path,
            paths_b.broker_ctl_socket_path
        );

        let uid = unsafe { libc::getuid() };
        let expected_prefix_a = format!("/tmp/mcp-pulse-{uid}-{}", home_fallback_hash8(&long_a));
        assert!(paths_a
            .socket_path
            .to_string_lossy()
            .starts_with(&expected_prefix_a));
        assert!(paths_a.socket_path.as_os_str().as_encoded_bytes().len() <= MAX_SUN_PATH_BYTES);
        assert!(
            paths_a
                .broker_ctl_socket_path
                .as_os_str()
                .as_encoded_bytes()
                .len()
                <= MAX_SUN_PATH_BYTES
        );

        let _ = fs::remove_dir(paths_a.socket_path.parent().unwrap());
        let _ = fs::remove_dir(paths_b.socket_path.parent().unwrap());
    }
}

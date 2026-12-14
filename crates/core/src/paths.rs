use std::ffi::CString;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::{CoreError, Result};

pub const MAX_SUN_PATH_BYTES: usize = 103;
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
    pub settings_path: PathBuf,
    pub profiles_path: PathBuf,
    pub user_profiles_path: PathBuf,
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

        let socket_path = resolve_socket_named(&data_dir, uid, "pulse.sock")?;
        let broker_socket_path = resolve_socket_named(&data_dir, uid, "broker.sock")?;
        let broker_ctl_socket_path = resolve_socket_named(&data_dir, uid, "broker-ctl.sock")?;

        Ok(Self {
            lock_path: data_dir.join("daemon.lock"),
            broker_lock_path: data_dir.join("broker.lock"),
            journal_path: data_dir.join("journal.json"),
            state_db_path: data_dir.join("state.db"),
            salt_path: data_dir.join("fingerprint.salt"),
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

    pub fn manifest_cache_path(&self, server_id: &str) -> PathBuf {
        self.manifest_cache_dir().join(format!("{server_id}.json"))
    }

    pub fn epochs_dir(&self) -> PathBuf {
        self.data_dir.join("epochs")
    }

    pub fn disable_v2_path(&self) -> PathBuf {
        self.config_dir.join("disable-v2")
    }
}

fn resolve_socket_named(data_dir: &Path, uid: u32, name: &str) -> Result<PathBuf> {
    let primary = data_dir.join(name);
    if primary.as_os_str().as_encoded_bytes().len() <= MAX_SUN_PATH_BYTES {
        return Ok(primary);
    }
    let fallback_dir = PathBuf::from(format!("/tmp/mcp-pulse-{uid}"));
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

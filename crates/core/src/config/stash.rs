use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use secrecy::zeroize::Zeroize;

use crate::config::{ClientId, StashedBlock};
use crate::fs_sync::{atomic_write_0600, zero_and_unlink};
use crate::paths::apply_tm_exclusion;
use crate::Result;

pub const MAX_BACKUPS_PER_CLIENT: usize = 20;

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

pub trait StashCodec: Send + Sync {
    fn write_stash(&self, client: ClientId, server: &str, block: &StashedBlock) -> Result<PathBuf>;
    fn read_stash(&self, client: ClientId, server: &str) -> Result<Option<StashedBlock>>;
    fn remove_stash(&self, client: ClientId, server: &str) -> Result<()>;
    fn list_stashed(&self) -> Result<Vec<(ClientId, String)>>;
}

#[derive(Debug, Clone)]
pub struct Plaintext0600Stash {
    stash_dir: PathBuf,
    backups_dir: PathBuf,
}

impl Plaintext0600Stash {
    pub fn new(stash_dir: PathBuf, backups_dir: PathBuf) -> Self {
        Self {
            stash_dir,
            backups_dir,
        }
    }

    pub fn stash_dir_path(&self) -> &Path {
        &self.stash_dir
    }

    pub fn stash_path(&self, client: ClientId, server: &str) -> PathBuf {
        let safe_server = sanitize_server_filename(server);
        self.stash_dir
            .join(format!("{}__{safe_server}.json", client.slug()))
    }

    pub fn create_backup(
        &self,
        client: ClientId,
        _target_path: &Path,
        raw_bytes: &[u8],
    ) -> Result<PathBuf> {
        fs::create_dir_all(&self.backups_dir)?;
        fs::set_permissions(&self.backups_dir, Permissions::from_mode(0o700))?;
        apply_tm_exclusion(&self.backups_dir)?;
        let client_backup_dir = self.backups_dir.join(client.slug());
        fs::create_dir_all(&client_backup_dir)?;
        fs::set_permissions(&client_backup_dir, Permissions::from_mode(0o700))?;
        apply_tm_exclusion(&client_backup_dir)?;

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let backup_path = client_backup_dir.join(format!("{now_ms:016}-{seq:06}.bak"));

        atomic_write_0600(&backup_path, raw_bytes)?;

        // Enforce rolling retention limit (max 20/client), removing oldest via zero_and_unlink.
        let mut all = self.list_backups(client)?;
        while all.len() > MAX_BACKUPS_PER_CLIENT {
            let oldest = all.remove(0);
            if oldest.exists() {
                zero_and_unlink(&oldest)?;
            }
        }

        Ok(backup_path)
    }

    pub fn list_backups(&self, client: ClientId) -> Result<Vec<PathBuf>> {
        let client_backup_dir = self.backups_dir.join(client.slug());
        if !client_backup_dir.exists() {
            return Ok(Vec::new());
        }
        let mut paths = Vec::new();
        for entry in fs::read_dir(&client_backup_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) == Some("bak") {
                paths.push(path);
            }
        }
        paths.sort();
        Ok(paths)
    }
}

impl StashCodec for Plaintext0600Stash {
    fn write_stash(&self, client: ClientId, server: &str, block: &StashedBlock) -> Result<PathBuf> {
        fs::create_dir_all(&self.stash_dir)?;
        fs::set_permissions(&self.stash_dir, Permissions::from_mode(0o700))?;
        apply_tm_exclusion(&self.stash_dir)?;
        let path = self.stash_path(client, server);
        let mut json_bytes = serde_json::to_vec(block)?;
        let res = atomic_write_0600(&path, &json_bytes);
        json_bytes.zeroize();
        res?;
        Ok(path)
    }

    fn read_stash(&self, client: ClientId, server: &str) -> Result<Option<StashedBlock>> {
        let path = self.stash_path(client, server);
        if !path.exists() {
            return Ok(None);
        }
        let mut raw = fs::read(&path)?;
        let parsed = serde_json::from_slice::<StashedBlock>(&raw);
        raw.zeroize();
        Ok(Some(parsed?))
    }

    fn remove_stash(&self, client: ClientId, server: &str) -> Result<()> {
        let path = self.stash_path(client, server);
        if !path.exists() {
            return Ok(());
        }
        zero_and_unlink(&path)?;
        Ok(())
    }

    fn list_stashed(&self) -> Result<Vec<(ClientId, String)>> {
        if !self.stash_dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.stash_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let mut raw = fs::read(&path)?;
            let parsed = serde_json::from_slice::<StashedBlock>(&raw);
            raw.zeroize();
            if let Ok(block) = parsed {
                out.push((block.client, block.server_name));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(out)
    }
}

pub(crate) fn sanitize_server_filename(server: &str) -> String {
    if server.is_empty() || server == "." || server == ".." {
        return format!("_hex_{}", hex::encode(server.as_bytes()));
    }
    let mut out = String::with_capacity(server.len());
    for b in server.bytes() {
        let safe = b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.';
        if safe {
            out.push(b as char);
        } else {
            out.push('_');
            out.push_str(&hex::encode([b]));
        }
    }
    if out.contains("..") {
        out = out.replace("..", "_2e_2e");
    }
    out
}

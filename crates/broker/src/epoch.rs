use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use mcp_pulse_core::fs_sync::atomic_write_0600;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedServerEpoch {
    pub server_id: String,
    pub exe_path: String,
    pub logical_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerEpochRecord {
    pub epoch: String,
    pub broker_pid: u32,
    pub broker_start_abstime: u64,
    pub expected_servers: Vec<ExpectedServerEpoch>,
}

#[derive(Debug, Clone)]
pub struct BrokerEpochFile {
    path: PathBuf,
    record: Arc<Mutex<BrokerEpochRecord>>,
}

impl BrokerEpochFile {
    pub fn new(
        epochs_dir: &Path,
        epoch: String,
        broker_pid: u32,
        broker_start_abstime: u64,
    ) -> io::Result<Self> {
        fs::create_dir_all(epochs_dir)?;
        fs::set_permissions(epochs_dir, Permissions::from_mode(0o700))?;
        let path = epochs_dir.join(format!("broker-epoch-{epoch}.json"));
        let record = BrokerEpochRecord {
            epoch,
            broker_pid,
            broker_start_abstime,
            expected_servers: Vec::new(),
        };
        Ok(Self {
            path,
            record: Arc::new(Mutex::new(record)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn write_initial(&self) -> io::Result<()> {
        let guard = self
            .record
            .lock()
            .map_err(|_| io::Error::other("epoch mutex poisoned"))?;
        let bytes = serde_json::to_vec_pretty(&*guard)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        atomic_write_0600(&self.path, &bytes)
    }

    /// Atomically updates and `F_FULLFSYNC`s the epoch file BEFORE spawning a new upstream child (VF1).
    pub fn record_server_before_spawn(&self, entry: ExpectedServerEpoch) -> io::Result<()> {
        let mut guard = self
            .record
            .lock()
            .map_err(|_| io::Error::other("epoch mutex poisoned"))?;
        if let Some(existing) = guard
            .expected_servers
            .iter_mut()
            .find(|s| s.server_id == entry.server_id && s.exe_path == entry.exe_path)
        {
            existing.logical_fingerprint = entry.logical_fingerprint;
        } else {
            guard.expected_servers.push(entry);
        }
        let bytes = serde_json::to_vec_pretty(&*guard)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        atomic_write_0600(&self.path, &bytes)
    }

    pub fn remove_file(&self) {
        let _ = fs::remove_file(&self.path);
    }
}

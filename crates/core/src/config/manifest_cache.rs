use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::fs_sync::atomic_write_0600;
use crate::Result;

pub const MANIFEST_CACHE_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskManifest {
    pub schema_version: u32,
    pub server_id: String,
    pub config_fingerprint: String,
    pub protocol_version: String,
    pub captured_at: i64,
    pub capabilities: serde_json::Value,
    pub tools: serde_json::Value,
    pub prompts: serde_json::Value,
    pub resources: serde_json::Value,
}

/// Writes `manifest_cache/<server_id>.json` atomically (`0600`, `tmp -> F_FULLFSYNC -> rename -> F_FULLFSYNC(dir)`, VF5).
pub fn write_manifest_atomic(path: &Path, manifest: &DiskManifest) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
            fs::set_permissions(parent, Permissions::from_mode(0o700))?;
        }
    }
    let bytes = serde_json::to_vec_pretty(manifest)?;
    atomic_write_0600(path, &bytes)?;
    Ok(())
}

/// Reads and validates a cached disk manifest against `schema_version`, optional `expected_fingerprint`,
/// and optional `requested_protocol`. Returns `Ok(None)` on cache miss or validation mismatch.
pub fn read_manifest_validated(
    path: &Path,
    expected_fingerprint: Option<&str>,
    requested_protocol: Option<&str>,
) -> Result<Option<DiskManifest>> {
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = fs::read(path)?;
    let manifest: DiskManifest = serde_json::from_slice(&bytes)?;

    if manifest.schema_version != MANIFEST_CACHE_SCHEMA_VERSION {
        return Ok(None);
    }
    if let Some(expected_fp) = expected_fingerprint {
        if manifest.config_fingerprint != expected_fp {
            return Ok(None);
        }
    }
    if let Some(req_proto) = requested_protocol {
        if manifest.protocol_version != req_proto {
            return Ok(None);
        }
    }
    Ok(Some(manifest))
}

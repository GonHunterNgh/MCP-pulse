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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_info: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supports_server_discover: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_meta: Option<serde_json::Value>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn disk_manifest_v2_5_round_trip_and_v2_4_backwards_compat() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("manifest_cache").join("cursor__c7.json");

        // 1. Legacy v2.4 DiskManifest JSON (without v2.5 optional fields) reads cleanly.
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let legacy_json = json!({
            "schema_version": 1,
            "server_id": "cursor__c7",
            "config_fingerprint": "fp-1",
            "protocol_version": "2025-03-26",
            "captured_at": 1_700_000_000,
            "capabilities": {"tools": {}},
            "tools": [{"name": "query"}],
            "prompts": [],
            "resources": []
        });
        fs::write(&path, serde_json::to_vec_pretty(&legacy_json).unwrap()).unwrap();

        let loaded = read_manifest_validated(&path, Some("fp-1"), Some("2025-03-26"))
            .unwrap()
            .expect("legacy v2.4 DiskManifest must deserialize");
        assert_eq!(loaded.server_info, None);
        assert_eq!(loaded.instructions, None);
        assert_eq!(loaded.supports_server_discover, None);
        assert_eq!(loaded.list_meta, None);

        // 2. v2.5 DiskManifest with all new fields populated round-trips atomically (0600).
        let v2_5 = DiskManifest {
            schema_version: MANIFEST_CACHE_SCHEMA_VERSION,
            server_id: "cursor__c7".into(),
            config_fingerprint: "fp-2".into(),
            protocol_version: "2026-07-28".into(),
            captured_at: 1_700_000_500,
            capabilities: json!({"tools": {}}),
            tools: json!([{"name": "query"}]),
            prompts: json!([]),
            resources: json!([]),
            server_info: Some(json!({"name": "context7", "version": "2.0.0"})),
            instructions: Some("Use query to search library docs".into()),
            supports_server_discover: Some(true),
            list_meta: Some(json!({"tools": {"cursor": null}})),
        };
        write_manifest_atomic(&path, &v2_5).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let loaded_v2_5 = read_manifest_validated(&path, Some("fp-2"), Some("2026-07-28"))
            .unwrap()
            .expect("v2.5 DiskManifest must round-trip");
        assert_eq!(loaded_v2_5, v2_5);
    }
}

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use toml_edit::{value, Array, ArrayOfTables, DocumentMut, Item, Table};

use crate::fs_sync::atomic_write_0600;
use crate::model::ConfiguredServer;
use crate::{CoreError, Result};

static PROFILE_BAK_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileConfig {
    pub name: String,
    pub display_name_vi: String,
    pub description_vi: String,
    #[serde(default)]
    pub display_name_en: String,
    #[serde(default)]
    pub description_en: String,
    pub builtin: bool,
    pub enabled_servers: Vec<String>,
    pub disabled_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileStore {
    active_profile: String,
    profiles: Vec<ProfileConfig>,
}

impl ProfileStore {
    pub fn defaults() -> Self {
        Self {
            active_profile: "all_enabled".to_string(),
            profiles: builtin_presets(),
        }
    }

    pub fn load_or_init_defaults(path: &Path) -> Result<Self> {
        if !path.exists() {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            let store = Self::defaults();
            store.save(path)?;
            return Ok(store);
        }

        let raw = fs::read_to_string(path)?;
        let doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: "profiles.toml".to_string(),
                detail: e.to_string(),
            })?;

        let active_profile = doc
            .get("active_profile")
            .and_then(|i| i.as_str())
            .unwrap_or("all_enabled")
            .to_string();

        let presets = builtin_presets();
        let mut loaded: Vec<ProfileConfig> = Vec::new();
        if let Some(tbl) = doc.get("profiles").and_then(|i| i.as_table()) {
            for (name, item) in tbl.iter() {
                let Some(pt) = item.as_table() else {
                    continue;
                };
                let preset = presets.iter().find(|p| p.name == name);
                let display_name_vi = pt
                    .get("display_name_vi")
                    .and_then(|i| i.as_str())
                    .unwrap_or(name)
                    .to_string();
                let description_vi = pt
                    .get("description_vi")
                    .and_then(|i| i.as_str())
                    .unwrap_or("")
                    .to_string();
                let display_name_en = pt
                    .get("display_name_en")
                    .and_then(|i| i.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string)
                    .or_else(|| preset.map(|p| p.display_name_en.clone()))
                    .unwrap_or_else(|| display_name_vi.clone());
                let description_en = pt
                    .get("description_en")
                    .and_then(|i| i.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string)
                    .or_else(|| preset.map(|p| p.description_en.clone()))
                    .unwrap_or_else(|| description_vi.clone());
                let builtin = pt.get("builtin").and_then(|i| i.as_bool()).unwrap_or(false);
                let enabled_servers = read_string_array(pt, "enabled_servers");
                let disabled_servers = read_string_array(pt, "disabled_servers");
                loaded.push(ProfileConfig {
                    name: name.to_string(),
                    display_name_vi,
                    description_vi,
                    display_name_en,
                    description_en,
                    builtin,
                    enabled_servers,
                    disabled_servers,
                });
            }
        }

        // Ensure all built-in presets always exist.
        for preset in presets {
            if !loaded.iter().any(|p| p.name == preset.name) {
                loaded.push(preset);
            }
        }

        let active_valid = loaded.iter().any(|p| p.name == active_profile);
        let active_profile = if active_valid {
            active_profile
        } else {
            "all_enabled".to_string()
        };

        Ok(Self {
            active_profile,
            profiles: loaded,
        })
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut doc = DocumentMut::new();
        doc["schema_version"] = value(2i64);
        doc["active_profile"] = value(self.active_profile.as_str());

        let mut profiles_tbl = Table::new();
        for p in &self.profiles {
            let mut tbl = Table::new();
            tbl["display_name_vi"] = value(p.display_name_vi.as_str());
            tbl["description_vi"] = value(p.description_vi.as_str());
            tbl["display_name_en"] = value(p.display_name_en.as_str());
            tbl["description_en"] = value(p.description_en.as_str());
            tbl["builtin"] = value(p.builtin);

            let mut enabled_arr = Array::new();
            for s in &p.enabled_servers {
                enabled_arr.push(s.as_str());
            }
            tbl["enabled_servers"] = Item::Value(toml_edit::Value::Array(enabled_arr));

            let mut disabled_arr = Array::new();
            for s in &p.disabled_servers {
                disabled_arr.push(s.as_str());
            }
            tbl["disabled_servers"] = Item::Value(toml_edit::Value::Array(disabled_arr));

            profiles_tbl.insert(&p.name, Item::Table(tbl));
        }
        doc["profiles"] = Item::Table(profiles_tbl);

        atomic_write_0600(path, doc.to_string().as_bytes())?;
        Ok(())
    }

    pub fn active_profile(&self) -> &str {
        &self.active_profile
    }

    pub fn list(&self) -> &[ProfileConfig] {
        &self.profiles
    }

    pub fn get(&self, name: &str) -> Option<&ProfileConfig> {
        self.profiles.iter().find(|p| p.name == name)
    }

    pub fn set_active(&mut self, name: &str) -> Result<()> {
        if self.get(name).is_none() {
            return Err(CoreError::InvalidState(format!("unknown profile '{name}'")));
        }
        self.active_profile = name.to_string();
        Ok(())
    }

    pub fn upsert_custom(
        &mut self,
        name: &str,
        display_name_vi: &str,
        description_vi: &str,
        enabled_servers: Vec<String>,
        disabled_servers: Vec<String>,
    ) -> Result<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidState(
                "profile name must not be empty".into(),
            ));
        }
        if let Some(existing) = self.profiles.iter_mut().find(|p| p.name == trimmed) {
            if existing.builtin {
                return Err(CoreError::InvalidState(format!(
                    "cannot overwrite builtin profile '{trimmed}'"
                )));
            }
            existing.display_name_vi = display_name_vi.to_string();
            existing.description_vi = description_vi.to_string();
            existing.display_name_en = display_name_vi.to_string();
            existing.description_en = description_vi.to_string();
            existing.enabled_servers = enabled_servers;
            existing.disabled_servers = disabled_servers;
        } else {
            self.profiles.push(ProfileConfig {
                name: trimmed.to_string(),
                display_name_vi: display_name_vi.to_string(),
                description_vi: description_vi.to_string(),
                display_name_en: display_name_vi.to_string(),
                description_en: description_vi.to_string(),
                builtin: false,
                enabled_servers,
                disabled_servers,
            });
        }
        Ok(())
    }
}

fn read_string_array(tbl: &Table, key: &str) -> Vec<String> {
    tbl.get(key)
        .and_then(|i| i.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

pub fn builtin_presets() -> Vec<ProfileConfig> {
    vec![
        ProfileConfig {
            name: "memory_saver".to_string(),
            display_name_vi: "Tiết kiệm RAM".to_string(),
            description_vi:
                "Tắt các MCP tự động hóa trình duyệt nặng nếu phát hiện (Playwright, Puppeteer, Chrome DevTools, Browser-Use)"
                    .to_string(),
            display_name_en: "Memory Saver".to_string(),
            description_en:
                "Disable heavy browser automation MCPs if detected (Playwright, Puppeteer, Chrome DevTools, Browser-Use)"
                    .to_string(),
            builtin: true,
            enabled_servers: Vec::new(),
            disabled_servers: vec![
                "playwright".into(),
                "puppeteer".into(),
                "chrome-devtools".into(),
                "browser-use".into(),
            ],
        },
        ProfileConfig {
            name: "all_enabled".to_string(),
            display_name_vi: "Bật toàn bộ MCP".to_string(),
            description_vi:
                "Bật lại toàn bộ MCP đã cấu hình (tôn trọng danh sách bảo vệ và Hermes toggle-only)"
                    .to_string(),
            display_name_en: "Enable All Configured".to_string(),
            description_en:
                "Re-enable all stashed/disabled MCP servers (respects denylist and Hermes toggle-only)"
                    .to_string(),
            builtin: true,
            enabled_servers: vec!["*".into()],
            disabled_servers: Vec::new(),
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfileEntry {
    pub client: String,
    pub server_name: String,
    pub enabled: bool,
    pub wrapped: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfileConfig {
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub created_at_unix: i64,
    pub entries: Vec<UserProfileEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserProfileStore {
    pub schema_version: u32,
    pub migrated_from_v1: bool,
    pub profiles: Vec<UserProfileConfig>,
}

impl Default for UserProfileStore {
    fn default() -> Self {
        Self::defaults()
    }
}

impl UserProfileStore {
    pub fn defaults() -> Self {
        Self {
            schema_version: 2,
            migrated_from_v1: false,
            profiles: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::defaults());
        }
        let raw = fs::read_to_string(path)?;
        let doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: "user_profiles.toml".to_string(),
                detail: e.to_string(),
            })?;

        let schema_version = doc
            .get("schema_version")
            .and_then(|i| i.as_integer())
            .map(|v| v.max(1) as u32)
            .unwrap_or(2);
        let migrated_from_v1 = doc
            .get("migrated_from_v1")
            .and_then(|i| i.as_bool())
            .unwrap_or(false);

        let mut profiles = Vec::new();
        if let Some(tbl) = doc.get("profiles").and_then(|i| i.as_table()) {
            for (name, item) in tbl.iter() {
                let Some(pt) = item.as_table() else {
                    continue;
                };
                let display_name = pt
                    .get("display_name")
                    .and_then(|i| i.as_str())
                    .unwrap_or(name)
                    .to_string();
                let description = pt
                    .get("description")
                    .and_then(|i| i.as_str())
                    .unwrap_or("")
                    .to_string();
                let created_at_unix = pt
                    .get("created_at_unix")
                    .and_then(|i| i.as_integer())
                    .unwrap_or(0);
                let entries = read_user_profile_entries(pt);
                profiles.push(UserProfileConfig {
                    name: name.to_string(),
                    display_name,
                    description,
                    created_at_unix,
                    entries,
                });
            }
        }

        Ok(Self {
            schema_version,
            migrated_from_v1,
            profiles,
        })
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }

        let mut doc = DocumentMut::new();
        doc["schema_version"] = value(2i64);
        doc["migrated_from_v1"] = value(self.migrated_from_v1);

        let mut profiles_tbl = Table::new();
        for p in &self.profiles {
            let mut tbl = Table::new();
            tbl["display_name"] = value(p.display_name.as_str());
            tbl["description"] = value(p.description.as_str());
            tbl["created_at_unix"] = value(p.created_at_unix);

            if p.entries.is_empty() {
                tbl["entries"] = Item::Value(toml_edit::Value::Array(Array::new()));
            } else {
                let mut aot = ArrayOfTables::new();
                for entry in &p.entries {
                    let mut et = Table::new();
                    et["client"] = value(entry.client.as_str());
                    et["server_name"] = value(entry.server_name.as_str());
                    et["enabled"] = value(entry.enabled);
                    et["wrapped"] = value(entry.wrapped);
                    aot.push(et);
                }
                tbl.insert("entries", Item::ArrayOfTables(aot));
            }
            profiles_tbl.insert(&p.name, Item::Table(tbl));
        }
        doc["profiles"] = Item::Table(profiles_tbl);

        atomic_write_0600(path, doc.to_string().as_bytes())?;
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<&UserProfileConfig> {
        self.profiles.iter().find(|p| p.name == name)
    }

    pub fn list(&self) -> &[UserProfileConfig] {
        &self.profiles
    }

    pub fn save_snapshot(
        &mut self,
        name: &str,
        description: &str,
        entries: Vec<UserProfileEntry>,
        overwrite: bool,
        now_unix: i64,
    ) -> Result<()> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::InvalidState(
                "profile name must not be empty".into(),
            ));
        }
        if is_builtin_profile_name(trimmed) {
            return Err(CoreError::ForbiddenProtectedTarget(format!(
                "cannot overwrite builtin profile '{trimmed}'"
            )));
        }
        if let Some(pos) = self.profiles.iter().position(|p| p.name == trimmed) {
            if !overwrite {
                return Err(CoreError::ServerAlreadyExists {
                    client: "user_profiles".into(),
                    server: trimmed.to_string(),
                });
            }
            self.profiles[pos] = UserProfileConfig {
                name: trimmed.to_string(),
                display_name: trimmed.to_string(),
                description: description.to_string(),
                created_at_unix: now_unix,
                entries,
            };
        } else {
            self.profiles.push(UserProfileConfig {
                name: trimmed.to_string(),
                display_name: trimmed.to_string(),
                description: description.to_string(),
                created_at_unix: now_unix,
                entries,
            });
        }
        Ok(())
    }

    pub fn delete_profile(&mut self, name: &str) -> Result<bool> {
        let trimmed = name.trim();
        if is_builtin_profile_name(trimmed) {
            return Err(CoreError::ForbiddenProtectedTarget(format!(
                "cannot delete builtin profile '{trimmed}'"
            )));
        }
        if let Some(pos) = self.profiles.iter().position(|p| p.name == trimmed) {
            self.profiles.remove(pos);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn load_or_init_with_migration(
        legacy_profiles_path: &Path,
        user_profiles_path: &Path,
        configured_servers: &[ConfiguredServer],
    ) -> Result<(ProfileStore, UserProfileStore, Vec<String>)> {
        let mut user_store = UserProfileStore::load(user_profiles_path)?;

        if !legacy_profiles_path.exists() {
            let store = ProfileStore::defaults();
            store.save(legacy_profiles_path)?;
            if !user_profiles_path.exists() {
                user_store.save(user_profiles_path)?;
            }
            return Ok((store, user_store, Vec::new()));
        }

        let raw_bytes = fs::read(legacy_profiles_path)?;
        let raw = String::from_utf8(raw_bytes.clone()).map_err(|e| CoreError::ConfigParse {
            client: "profiles.toml".to_string(),
            detail: format!("non-UTF-8 profiles.toml: {e}"),
        })?;
        let doc = raw
            .parse::<DocumentMut>()
            .map_err(|e| CoreError::ConfigParse {
                client: "profiles.toml".to_string(),
                detail: e.to_string(),
            })?;

        let schema_ver = doc
            .get("schema_version")
            .and_then(|i| i.as_integer())
            .unwrap_or(1);

        let mut has_legacy_profiles = false;
        if let Some(tbl) = doc.get("profiles").and_then(|i| i.as_table()) {
            for (name, item) in tbl.iter() {
                if item.as_table().is_some() && !is_builtin_profile_name(name) {
                    has_legacy_profiles = true;
                    break;
                }
            }
        }

        if schema_ver < 2 && has_legacy_profiles {
            // 1. Collision-proof backup `profiles.toml.v1.<unix_secs>.<pid>.bak` (0600).
            let bak_path = collision_proof_v1_backup_path(legacy_profiles_path);
            atomic_write_0600(&bak_path, &raw_bytes)?;

            // 2. Migrate non-builtin / legacy v1 profiles into `user_profiles.toml` idempotently.
            let mut warnings = Vec::new();
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);

            if let Some(tbl) = doc.get("profiles").and_then(|i| i.as_table()) {
                for (name, item) in tbl.iter() {
                    if is_builtin_profile_name(name) {
                        continue;
                    }
                    let Some(pt) = item.as_table() else {
                        continue;
                    };
                    let target_name = format!("Legacy ({name})");
                    if user_store.profiles.iter().any(|p| p.name == target_name) {
                        continue;
                    }

                    let enabled_servers = read_string_array(pt, "enabled_servers");
                    let disabled_servers = read_string_array(pt, "disabled_servers");

                    for srv in enabled_servers
                        .iter()
                        .filter(|s| s.as_str() != "*")
                        .chain(disabled_servers.iter())
                    {
                        if !configured_servers.iter().any(|cs| cs.server_name == *srv) {
                            warnings.push(format!(
                                "legacy profile '{name}': server '{srv}' not found in configured servers (skipped)"
                            ));
                        }
                    }

                    let has_wildcard = enabled_servers.iter().any(|s| s == "*");
                    let mut seen = HashSet::new();
                    let mut entries = Vec::new();
                    for cs in configured_servers {
                        let in_disabled = disabled_servers.iter().any(|s| s == &cs.server_name);
                        let in_enabled = enabled_servers.iter().any(|s| s == &cs.server_name);
                        let enabled_opt = if in_disabled {
                            Some(false)
                        } else if has_wildcard || in_enabled {
                            Some(true)
                        } else {
                            None
                        };
                        if let Some(enabled) = enabled_opt {
                            let slug = cs.client.slug().to_string();
                            if seen.insert((slug.clone(), cs.server_name.clone())) {
                                entries.push(UserProfileEntry {
                                    client: slug,
                                    server_name: cs.server_name.clone(),
                                    enabled,
                                    wrapped: false,
                                });
                            }
                        }
                    }

                    let desc_en = pt
                        .get("description_en")
                        .and_then(|i| i.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let desc_vi = pt
                        .get("description_vi")
                        .and_then(|i| i.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let description = desc_en
                        .or(desc_vi)
                        .unwrap_or_else(|| format!("Migrated from v1 profile '{name}'"));

                    user_store.profiles.push(UserProfileConfig {
                        name: target_name.clone(),
                        display_name: target_name,
                        description,
                        created_at_unix: now_unix,
                        entries,
                    });
                }
            }

            user_store.schema_version = 2;
            user_store.migrated_from_v1 = true;
            user_store.save(user_profiles_path)?;

            // 5. Atomically update `profiles.toml` to v2 with ONLY the 2 universal builtins.
            let prev_active = doc
                .get("active_profile")
                .and_then(|i| i.as_str())
                .unwrap_or("all_enabled");
            let mut v2_store = ProfileStore::defaults();
            if is_builtin_profile_name(prev_active) {
                let _ = v2_store.set_active(prev_active);
            }
            v2_store.save(legacy_profiles_path)?;

            return Ok((v2_store, user_store, warnings));
        }

        // Already schema_version >= 2 (or < 2 with no legacy profiles): ensure v2 schema_version.
        let mut store = ProfileStore::load_or_init_defaults(legacy_profiles_path)?;
        if schema_ver < 2 {
            // Keep only builtins in profiles.toml and bump schema_version = 2.
            let prev_active = store.active_profile().to_string();
            store = ProfileStore::defaults();
            if is_builtin_profile_name(&prev_active) {
                let _ = store.set_active(&prev_active);
            }
            store.save(legacy_profiles_path)?;
        }
        if !user_profiles_path.exists() {
            user_store.save(user_profiles_path)?;
        }
        Ok((store, user_store, Vec::new()))
    }
}

fn is_builtin_profile_name(name: &str) -> bool {
    matches!(name, "memory_saver" | "all_enabled")
}

fn collision_proof_v1_backup_path(legacy_profiles_path: &Path) -> std::path::PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pid = std::process::id();
    let file_name = legacy_profiles_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("profiles.toml");
    let mut bak = legacy_profiles_path.with_file_name(format!("{file_name}.v1.{ts}.{pid}.bak"));
    if bak.exists() {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        bak = legacy_profiles_path.with_file_name(format!("{file_name}.v1.{ms}.{pid}.bak"));
        if bak.exists() {
            let seq = PROFILE_BAK_SEQ.fetch_add(1, Ordering::Relaxed);
            bak =
                legacy_profiles_path.with_file_name(format!("{file_name}.v1.{ms}.{pid}.{seq}.bak"));
        }
    }
    bak
}

fn read_user_profile_entries(pt: &Table) -> Vec<UserProfileEntry> {
    let parse_table = |t: &Table| -> Option<UserProfileEntry> {
        let client = t.get("client")?.as_str()?.to_string();
        let server_name = t.get("server_name")?.as_str()?.to_string();
        let enabled = t.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
        let wrapped = t.get("wrapped").and_then(|v| v.as_bool()).unwrap_or(false);
        Some(UserProfileEntry {
            client,
            server_name,
            enabled,
            wrapped,
        })
    };

    if let Some(aot) = pt.get("entries").and_then(|i| i.as_array_of_tables()) {
        return aot.iter().filter_map(parse_table).collect();
    }
    if let Some(arr) = pt.get("entries").and_then(|i| i.as_array()) {
        return arr
            .iter()
            .filter_map(|v| v.as_inline_table())
            .filter_map(|it| {
                let client = it.get("client")?.as_str()?.to_string();
                let server_name = it.get("server_name")?.as_str()?.to_string();
                let enabled = it.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                let wrapped = it.get("wrapped").and_then(|v| v.as_bool()).unwrap_or(false);
                Some(UserProfileEntry {
                    client,
                    server_name,
                    enabled,
                    wrapped,
                })
            })
            .collect();
    }
    Vec::new()
}

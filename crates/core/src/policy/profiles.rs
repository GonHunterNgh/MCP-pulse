use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use toml_edit::{value, Array, DocumentMut, Item, Table};

use crate::fs_sync::atomic_write_0600;
use crate::{CoreError, Result};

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

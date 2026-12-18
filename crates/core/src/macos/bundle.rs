use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use crate::macos::code_sign::static_signing_identifier;
use crate::macos::spawn::{spawn_clean, CleanSpawnSpec, CleanStdio};

pub const CURSOR_BUNDLE_ID: &str = "com.todesktop.230313mzl4w4u92";
pub const WINDSURF_BUNDLE_ID: &str = "com.exafunction.windsurf";
pub const ORCA_BUNDLE_ID: &str = "com.stablyai.orca";
pub const CHATGPT_BUNDLE_ID: &str = "com.openai.chat";
pub const CODEX_BUNDLE_ID: &str = "com.openai.codex";
pub const VSCODE_INSIDERS_BUNDLE_ID: &str = "com.microsoft.VSCodeInsiders";

const MAX_CACHE_ENTRIES: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePlistInfo {
    pub app_root: PathBuf,
    pub bundle_id: Option<String>,
    pub executable: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundlePlistLookup {
    Unreadable,
    Parsed(BundlePlistInfo),
}

#[derive(Debug, Default)]
pub struct BundleIdCache {
    entries: HashMap<(PathBuf, Option<SystemTime>), BundlePlistLookup>,
}

impl BundleIdCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn lookup(&mut self, bundle_or_plist: &Path) -> BundlePlistLookup {
        let (app_root, plist_path) = resolve_app_and_plist_paths(bundle_or_plist);
        self.lookup_resolved(app_root, plist_path)
    }

    fn lookup_canonical_app_root(&mut self, canon_app_root: &Path) -> BundlePlistLookup {
        let app_root = canon_app_root.to_path_buf();
        let plist_path = app_root.join("Contents").join("Info.plist");
        self.lookup_resolved(app_root, plist_path)
    }

    fn lookup_resolved(&mut self, app_root: PathBuf, plist_path: PathBuf) -> BundlePlistLookup {
        let plist_mtime = fs::metadata(&plist_path).and_then(|m| m.modified()).ok();
        let cache_key = (app_root.clone(), plist_mtime);
        if let Some(cached) = self.entries.get(&cache_key) {
            return cached.clone();
        }
        if self.entries.len() >= MAX_CACHE_ENTRIES {
            self.entries.clear();
        }
        let result = read_bundle_plist_uncached(&plist_path, &app_root);
        // Avoid caching transient unreadable reads when Info.plist exists on disk (e.g. chmod/plutil hiccup).
        if matches!(result, BundlePlistLookup::Parsed(_)) || plist_mtime.is_none() {
            self.entries.insert(cache_key, result.clone());
        }
        result
    }
}

fn global_bundle_cache() -> &'static Mutex<BundleIdCache> {
    static CACHE: OnceLock<Mutex<BundleIdCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(BundleIdCache::new()))
}

pub fn lookup_bundle_plist_cached(bundle_or_plist: &Path) -> BundlePlistLookup {
    let mut guard = global_bundle_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.lookup(bundle_or_plist)
}

fn lookup_bundle_plist_cached_canonical(canon_app_root: &Path) -> BundlePlistLookup {
    let mut guard = global_bundle_cache()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.lookup_canonical_app_root(canon_app_root)
}

pub fn resolve_bundle_id(bundle_or_plist: &Path) -> Option<String> {
    match lookup_bundle_plist_cached(bundle_or_plist) {
        BundlePlistLookup::Parsed(info) => info.bundle_id,
        BundlePlistLookup::Unreadable => None,
    }
}

pub fn resolve_bundle_executable(bundle_or_plist: &Path) -> Option<String> {
    match lookup_bundle_plist_cached(bundle_or_plist) {
        BundlePlistLookup::Parsed(info) => info.executable,
        BundlePlistLookup::Unreadable => None,
    }
}

const IDENTIFIED_HOST_CACHE_TTL: Duration = Duration::from_secs(30);

type IdentifiedHostCacheMap = HashMap<String, (Instant, Option<&'static str>)>;

fn global_identified_host_cache() -> &'static Mutex<IdentifiedHostCacheMap> {
    static CACHE: OnceLock<Mutex<IdentifiedHostCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Identifies bundled AI hosts (`Cursor`, `Windsurf`, `Orca`, `ChatGPT`/`Codex`) from an `.app`
/// executable path (or signed executable) using `CFBundleIdentifier` / code-signing identifier
/// (cached by `exe_path` for 30s and by `(app_root, plist_mtime)`), with canonical path fallback
/// ONLY when `Info.plist` is unreadable and the canonical path starts with `/Applications/{...}`
/// or `~/Applications/{...}`.
pub fn identify_bundled_ai_host(exe_path: &str) -> Option<&'static str> {
    if exe_path.is_empty() {
        return None;
    }
    let now = Instant::now();
    {
        let cache = global_identified_host_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some((ts, cached)) = cache.get(exe_path) {
            if now.duration_since(*ts) < IDENTIFIED_HOST_CACHE_TTL {
                return *cached;
            }
        }
    }
    let (computed, cacheable) = identify_bundled_ai_host_uncached(exe_path);
    if cacheable {
        let mut cache = global_identified_host_cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !cache.contains_key(exe_path) && cache.len() >= MAX_CACHE_ENTRIES {
            cache.retain(|_, (ts, _)| now.duration_since(*ts) < IDENTIFIED_HOST_CACHE_TTL);
            if cache.len() >= MAX_CACHE_ENTRIES {
                cache.clear();
            }
        }
        cache.insert(exe_path.to_string(), (now, computed));
    }
    computed
}

/// Fail-closed host identification for kill/denylist protection checks: trusts fresh
/// deterministic cache hits (both positive and negative), while `identify_bundled_ai_host_uncached`
/// never negatively caches `BundlePlistLookup::Unreadable` so transient metadata failures
/// re-verify fresh on the next call.
pub fn identify_bundled_ai_host_for_protection(exe_path: &str) -> Option<&'static str> {
    identify_bundled_ai_host(exe_path)
}

fn identify_bundled_ai_host_uncached(exe_path: &str) -> (Option<&'static str>, bool) {
    if !exe_path.contains(".app/") && !exe_path.ends_with(".app") {
        let p = Path::new(exe_path);
        if p.is_file() {
            if let Some(id) = static_signing_identifier(p) {
                return (map_bundle_id_to_host(&id), true);
            }
        }
        return (None, true);
    }
    let Some(canon_app_root) = canonical_outermost_app_root(exe_path) else {
        return (None, false);
    };
    match lookup_bundle_plist_cached_canonical(&canon_app_root) {
        BundlePlistLookup::Parsed(info) => {
            if let Some(bid) = info
                .bundle_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return (map_bundle_id_to_host(bid), true);
            }
            if let Some(id) = static_signing_identifier(&canon_app_root) {
                return (map_bundle_id_to_host(&id), true);
            }
            (None, true)
        }
        BundlePlistLookup::Unreadable => {
            if let Some(id) = static_signing_identifier(&canon_app_root)
                .or_else(|| static_signing_identifier(Path::new(exe_path)))
            {
                if let Some(host) = map_bundle_id_to_host(&id) {
                    return (Some(host), true);
                }
            }
            let fallback = trusted_unreadable_fallback(&canon_app_root);
            // Never negatively cache unreadable bundle metadata so protection fails closed
            // once the plist becomes readable again.
            (fallback, fallback.is_some())
        }
    }
}

pub fn map_bundle_id_to_host(bundle_id: &str) -> Option<&'static str> {
    match bundle_id.trim() {
        CURSOR_BUNDLE_ID => Some("Cursor"),
        WINDSURF_BUNDLE_ID => Some("Windsurf"),
        ORCA_BUNDLE_ID => Some("Orca"),
        CHATGPT_BUNDLE_ID | CODEX_BUNDLE_ID => Some("Codex"),
        VSCODE_INSIDERS_BUNDLE_ID => Some("VS Code Insiders"),
        _ => None,
    }
}

/// Extracts the outermost `*.app` bundle `(display_name, bundle_path)` from `exe_path`.
pub fn extract_outermost_app_root(exe_path: &str) -> Option<(String, String)> {
    let mut prefix = String::new();
    for part in Path::new(exe_path).components() {
        if matches!(part, Component::ParentDir) {
            return None;
        }
        let comp = part.as_os_str().to_string_lossy();
        if comp == "/" {
            prefix.push('/');
        } else {
            if !prefix.is_empty() && !prefix.ends_with('/') {
                prefix.push('/');
            }
            prefix.push_str(&comp);
        }
        if let Some(name) = comp.strip_suffix(".app") {
            if !name.is_empty() {
                return Some((name.to_string(), prefix));
            }
        }
    }
    None
}

fn canonical_outermost_app_root(exe_path: &str) -> Option<PathBuf> {
    if Path::new(exe_path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    if let Ok(canon_exe) = fs::canonicalize(exe_path) {
        let canon_str = canon_exe.to_string_lossy();
        if let Some((_, root)) = extract_outermost_app_root(&canon_str) {
            return Some(PathBuf::from(root));
        }
    }
    let (_, raw_root) = extract_outermost_app_root(exe_path)?;
    if let Ok(canon_root) = fs::canonicalize(&raw_root) {
        if canon_root
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.ends_with(".app"))
        {
            return Some(canon_root);
        }
        let canon_str = canon_root.to_string_lossy();
        if let Some((_, root)) = extract_outermost_app_root(&canon_str) {
            return Some(PathBuf::from(root));
        }
        return Some(canon_root);
    }
    Some(PathBuf::from(raw_root))
}

fn trusted_unreadable_fallback(canon_app_root: &Path) -> Option<&'static str> {
    let p = canon_app_root.to_str()?;
    let home_prefixes: Vec<String> = std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|home| {
            let mut list = vec![home.join("Applications")];
            if let Ok(chome) = fs::canonicalize(&home) {
                if chome != home {
                    list.push(chome.join("Applications"));
                }
            }
            list.into_iter()
                .filter_map(|dir| dir.to_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let matches_app = |app_name: &str| -> bool {
        let global_prefix = format!("/Applications/{app_name}");
        if starts_with_app_prefix(p, &global_prefix) {
            return true;
        }
        home_prefixes.iter().any(|hp| {
            let user_prefix = format!("{hp}/{app_name}");
            starts_with_app_prefix(p, &user_prefix)
        })
    };

    if matches_app("Cursor") {
        Some("Cursor")
    } else if matches_app("Windsurf") {
        Some("Windsurf")
    } else if matches_app("Orca") {
        Some("Orca")
    } else if matches_app("ChatGPT") || matches_app("Codex") {
        Some("Codex")
    } else if matches_app("Visual Studio Code - Insiders") {
        Some("VS Code Insiders")
    } else {
        None
    }
}

fn starts_with_app_prefix(path_str: &str, prefix: &str) -> bool {
    let Some(rest) = path_str.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with(".app") || rest.starts_with('/') || rest.starts_with(' ')
}

fn resolve_app_and_plist_paths(bundle_or_plist: &Path) -> (PathBuf, PathBuf) {
    if bundle_or_plist.file_name().and_then(|s| s.to_str()) == Some("Info.plist")
        || bundle_or_plist.is_file()
    {
        let app_root = bundle_or_plist
            .parent()
            .and_then(|contents| contents.parent())
            .unwrap_or(bundle_or_plist);
        let canon_app = fs::canonicalize(app_root).unwrap_or_else(|_| app_root.to_path_buf());
        (canon_app, bundle_or_plist.to_path_buf())
    } else {
        let canon_app =
            fs::canonicalize(bundle_or_plist).unwrap_or_else(|_| bundle_or_plist.to_path_buf());
        let plist = canon_app.join("Contents").join("Info.plist");
        (canon_app, plist)
    }
}

fn read_bundle_plist_uncached(plist_path: &Path, app_root: &Path) -> BundlePlistLookup {
    let Ok(bytes) = fs::read(plist_path) else {
        return BundlePlistLookup::Unreadable;
    };
    let xml = if bytes.starts_with(b"bplist") {
        let spec = CleanSpawnSpec {
            program: PathBuf::from("/usr/bin/plutil"),
            args: vec![
                "-convert".into(),
                "xml1".into(),
                "-o".into(),
                "-".into(),
                plist_path.to_string_lossy().into_owned(),
            ],
            clear_env: true,
            path_env: Some("/usr/bin:/bin".into()),
            stdin: CleanStdio::Null,
            stdout: CleanStdio::Piped,
            stderr: CleanStdio::Null,
            new_process_group: true,
            ..Default::default()
        };
        let Ok(child) = spawn_clean(&spec, &[]) else {
            return BundlePlistLookup::Unreadable;
        };
        let Ok(out) = child.wait_with_output() else {
            return BundlePlistLookup::Unreadable;
        };
        if !out.status.success() {
            return BundlePlistLookup::Unreadable;
        }
        let Ok(s) = String::from_utf8(out.stdout) else {
            return BundlePlistLookup::Unreadable;
        };
        s
    } else {
        let Ok(s) = std::str::from_utf8(&bytes) else {
            return BundlePlistLookup::Unreadable;
        };
        s.to_string()
    };

    BundlePlistLookup::Parsed(BundlePlistInfo {
        app_root: app_root.to_path_buf(),
        bundle_id: parse_plist_string_key(&xml, "CFBundleIdentifier"),
        executable: parse_plist_string_key(&xml, "CFBundleExecutable"),
    })
}

pub fn parse_plist_string_key(xml: &str, key_name: &str) -> Option<String> {
    let key_tag = format!("<key>{key_name}</key>");
    let key_pos = xml.find(&key_tag)?;
    let mut rest = xml[key_pos + key_tag.len()..].trim_start();
    while let Some(after_comment_open) = rest.strip_prefix("<!--") {
        let end_comment = after_comment_open.find("-->")?;
        rest = after_comment_open[end_comment + 3..].trim_start();
    }
    let after_open = rest.strip_prefix("<string>")?;
    let end_idx = after_open.find("</string>")?;
    let val = after_open[..end_idx].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_protection_lookup_caches_deterministic_negative_but_not_unreadable() {
        let tmp = TempDir::new().unwrap();

        // 1. Deterministic non-AI `.app` with readable Info.plist IS negatively cached.
        let non_ai_app = tmp.path().join("NotesApp.app");
        let non_ai_contents = non_ai_app.join("Contents");
        let non_ai_exe = non_ai_contents.join("MacOS").join("NotesApp");
        fs::create_dir_all(non_ai_exe.parent().unwrap()).unwrap();
        fs::write(&non_ai_exe, b"#!/bin/sh\n").unwrap();
        fs::write(
            non_ai_contents.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.example.notes</string></dict></plist>"#,
        )
        .unwrap();

        let non_ai_exe_str = non_ai_exe.to_string_lossy().into_owned();
        assert_eq!(
            identify_bundled_ai_host_for_protection(&non_ai_exe_str),
            None
        );
        {
            let cache = global_identified_host_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert_eq!(cache.get(&non_ai_exe_str).map(|(_, v)| *v), Some(None));
        }

        // 2. Unreadable Info.plist is NEVER negatively cached so protection fails closed once readable.
        let cursor_app = tmp.path().join("DelayedCursor.app");
        let cursor_contents = cursor_app.join("Contents");
        let cursor_exe = cursor_contents.join("MacOS").join("Cursor");
        fs::create_dir_all(cursor_exe.parent().unwrap()).unwrap();
        fs::write(&cursor_exe, b"#!/bin/sh\n").unwrap();

        let cursor_exe_str = cursor_exe.to_string_lossy().into_owned();
        assert_eq!(
            identify_bundled_ai_host_for_protection(&cursor_exe_str),
            None
        );
        {
            let cache = global_identified_host_cache()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            assert!(
                !cache.contains_key(&cursor_exe_str),
                "unreadable bundle must never be negatively cached"
            );
        }

        // Now write Cursor's Info.plist -> next protection check MUST immediately see Cursor!
        fs::write(
            cursor_contents.join("Info.plist"),
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>{CURSOR_BUNDLE_ID}</string></dict></plist>"#
            ),
        )
        .unwrap();
        assert_eq!(
            identify_bundled_ai_host_for_protection(&cursor_exe_str),
            Some("Cursor")
        );
    }
}

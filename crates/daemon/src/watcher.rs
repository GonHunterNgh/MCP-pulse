use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mcp_pulse_core::config::{discover_client_configs, ClientId};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

pub const SELF_WRITE_TTL: Duration = Duration::from_secs(5);
pub const IN_FLIGHT_WRITE_TTL: Duration = Duration::from_secs(30);
pub const WATCHER_DEBOUNCE: Duration = Duration::from_millis(200);
pub const NEW_CLIENT_POLL_INTERVAL: Duration = Duration::from_secs(30);
pub const CONTENT_RECONCILE_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
struct RecentWriteEntry {
    sha256: String,
    recorded_at: Instant,
}

#[derive(Debug)]
pub struct InFlightWriteGuard {
    key: PathBuf,
    in_flight: Arc<Mutex<HashMap<PathBuf, (usize, Instant)>>>,
}

impl Drop for InFlightWriteGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.in_flight.lock() {
            if let Some((cnt, _)) = map.get_mut(&self.key) {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    map.remove(&self.key);
                }
            }
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct RecentWrites {
    entries: Arc<Mutex<HashMap<PathBuf, RecentWriteEntry>>>,
    in_flight: Arc<Mutex<HashMap<PathBuf, (usize, Instant)>>>,
}

impl RecentWrites {
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks `path` as having an active daemon self-write before disk mutation begins so
    /// FSEvents / reconcile scans defer evaluation until the write completes and records
    /// its final `sha256_after` (preventing 200ms FSEvents debounce races).
    #[must_use]
    pub fn record_in_flight(&self, path: &Path) -> InFlightWriteGuard {
        let key = normalize_key_path(path);
        let now = Instant::now();
        if let Ok(mut map) = self.in_flight.lock() {
            map.retain(|_, (_, ts)| now.duration_since(*ts) <= IN_FLIGHT_WRITE_TTL);
            let entry = map.entry(key.clone()).or_insert((0, now));
            entry.0 = entry.0.saturating_add(1);
            entry.1 = now;
        }
        InFlightWriteGuard {
            key,
            in_flight: Arc::clone(&self.in_flight),
        }
    }

    pub fn is_in_flight(&self, path: &Path) -> bool {
        let key = normalize_key_path(path);
        let now = Instant::now();
        let Ok(mut map) = self.in_flight.lock() else {
            return false;
        };
        map.retain(|_, (_, ts)| now.duration_since(*ts) <= IN_FLIGHT_WRITE_TTL);
        map.get(&key)
            .is_some_and(|(cnt, ts)| *cnt > 0 && now.duration_since(*ts) <= IN_FLIGHT_WRITE_TTL)
    }

    pub fn record(&self, path: &Path, sha256: String) {
        let key = normalize_key_path(path);
        let now = Instant::now();
        if let Ok(mut map) = self.entries.lock() {
            map.retain(|_, v| now.duration_since(v.recorded_at) <= SELF_WRITE_TTL);
            map.insert(
                key,
                RecentWriteEntry {
                    sha256,
                    recorded_at: now,
                },
            );
        }
    }

    pub fn is_recent_self_write(&self, path: &Path, sha256: &str) -> bool {
        let key = normalize_key_path(path);
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return false;
        };
        map.retain(|_, v| now.duration_since(v.recorded_at) <= SELF_WRITE_TTL);
        map.get(&key).is_some_and(|e| {
            now.duration_since(e.recorded_at) <= SELF_WRITE_TTL && e.sha256 == sha256
        })
    }

    /// One-shot 5s self-write suppression: consumes matching recent write entry once matched.
    pub fn consume_recent_self_write(&self, path: &Path, sha256: &str) -> bool {
        let key = normalize_key_path(path);
        let now = Instant::now();
        let Ok(mut map) = self.entries.lock() else {
            return false;
        };
        map.retain(|_, v| now.duration_since(v.recorded_at) <= SELF_WRITE_TTL);
        if let Some(entry) = map.get(&key) {
            if now.duration_since(entry.recorded_at) <= SELF_WRITE_TTL && entry.sha256 == sha256 {
                map.remove(&key);
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone)]
pub struct ExternalConfigChange {
    pub client: ClientId,
    pub path: PathBuf,
}

pub struct ConfigWatcherGuard {
    _task: tokio::task::JoinHandle<()>,
}

fn sha256_file_hex(path: &Path) -> Option<String> {
    fs::read(path).ok().map(|b| hex::encode(Sha256::digest(&b)))
}

#[derive(Debug, Clone)]
struct ScannedConfigEntry {
    client: ClientId,
    raw_path: PathBuf,
    norm_path: PathBuf,
    existing_parent: Option<PathBuf>,
    cur_hash: Option<String>,
}

fn scan_client_configs_blocking(home: &Path) -> Vec<ScannedConfigEntry> {
    discover_client_configs(home)
        .into_iter()
        .map(|loc| {
            let norm_path = normalize_key_path(&loc.path);
            let existing_parent = loc
                .path
                .parent()
                .filter(|p| p.is_dir())
                .map(Path::to_path_buf);
            let cur_hash = if loc.path.is_file() {
                sha256_file_hex(&loc.path)
            } else {
                None
            };
            ScannedConfigEntry {
                client: loc.client,
                raw_path: loc.path,
                norm_path,
                existing_parent,
                cur_hash,
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn apply_scanned_client_configs(
    scanned: Vec<ScannedConfigEntry>,
    watcher: &mut RecommendedWatcher,
    watched_dirs: &mut HashSet<PathBuf>,
    path_to_client: &mut HashMap<PathBuf, ClientId>,
    last_known_hashes: &mut HashMap<PathBuf, Option<String>>,
    recent_writes: &RecentWrites,
    out_tx: &mpsc::UnboundedSender<ExternalConfigChange>,
    emit_changes: bool,
) {
    for entry in scanned {
        let norm = entry.norm_path;
        path_to_client.insert(norm.clone(), entry.client);
        path_to_client.insert(entry.raw_path, entry.client);

        if let Some(parent) = entry.existing_parent {
            if !watched_dirs.contains(&parent)
                && watcher.watch(&parent, RecursiveMode::NonRecursive).is_ok()
            {
                watched_dirs.insert(parent);
            }
        }

        if emit_changes && recent_writes.is_in_flight(&norm) {
            continue;
        }

        let prev_hash = last_known_hashes.get(&norm).cloned().flatten();
        let changed = match (&prev_hash, &entry.cur_hash) {
            (Some(p), Some(c)) => p != c,
            (None, Some(_)) | (Some(_), None) => true,
            (None, None) => false,
        };
        if !last_known_hashes.contains_key(&norm) || changed {
            last_known_hashes.insert(norm.clone(), entry.cur_hash.clone());
            if emit_changes && changed {
                if let Some(ref sha) = entry.cur_hash {
                    if recent_writes.consume_recent_self_write(&norm, sha) {
                        continue;
                    }
                }
                let _ = out_tx.send(ExternalConfigChange {
                    client: entry.client,
                    path: norm,
                });
            }
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
fn scan_client_configs_and_reconcile(
    home: &Path,
    watcher: &mut RecommendedWatcher,
    watched_dirs: &mut HashSet<PathBuf>,
    path_to_client: &mut HashMap<PathBuf, ClientId>,
    last_known_hashes: &mut HashMap<PathBuf, Option<String>>,
    recent_writes: &RecentWrites,
    out_tx: &mpsc::UnboundedSender<ExternalConfigChange>,
    emit_changes: bool,
) {
    let scanned = scan_client_configs_blocking(home);
    apply_scanned_client_configs(
        scanned,
        watcher,
        watched_dirs,
        path_to_client,
        last_known_hashes,
        recent_writes,
        out_tx,
        emit_changes,
    );
}

pub fn spawn_config_watcher(
    home: &Path,
    recent_writes: RecentWrites,
    out_tx: mpsc::UnboundedSender<ExternalConfigChange>,
) -> Option<ConfigWatcherGuard> {
    let home_buf = home.to_path_buf();
    let locations = discover_client_configs(&home_buf);
    let mut path_to_client: HashMap<PathBuf, ClientId> = HashMap::new();
    let mut watched_dirs: HashSet<PathBuf> = HashSet::new();
    let mut last_known_hashes: HashMap<PathBuf, Option<String>> = HashMap::new();

    let (raw_tx, mut raw_rx) = mpsc::unbounded_channel::<PathBuf>();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<Event>| {
        if let Ok(ev) = res {
            if matches!(
                ev.kind,
                EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
            ) {
                for p in ev.paths {
                    let _ = raw_tx.send(p);
                }
            }
        }
    })
    .ok()?;

    for loc in locations {
        let norm = normalize_key_path(&loc.path);
        path_to_client.insert(norm.clone(), loc.client);
        path_to_client.insert(loc.path.clone(), loc.client);
        let init_hash = if loc.path.is_file() {
            sha256_file_hex(&loc.path)
        } else {
            None
        };
        last_known_hashes.insert(norm, init_hash);
        if let Some(parent) = loc.path.parent() {
            if parent.is_dir()
                && !watched_dirs.contains(parent)
                && watcher.watch(parent, RecursiveMode::NonRecursive).is_ok()
            {
                watched_dirs.insert(parent.to_path_buf());
            }
        }
    }

    let task = tokio::spawn(async move {
        let mut watcher = watcher;
        let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Single 30s poll covers both new-client discovery and content reconciliation without
        // blocking Tokio async worker threads or firing duplicate scans at 60s boundaries.
        let mut reconcile_poll = tokio::time::interval(NEW_CLIENT_POLL_INTERVAL);
        reconcile_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        reconcile_poll.tick().await;

        loop {
            tokio::select! {
                maybe_path = raw_rx.recv() => {
                    let Some(path) = maybe_path else { break; };
                    let norm = normalize_key_path(&path);
                    if path_to_client.contains_key(&norm) || path_to_client.contains_key(&path) {
                        pending.insert(norm, Instant::now());
                    }
                }
                _ = reconcile_poll.tick() => {
                    let home_scan = home_buf.clone();
                    if let Ok(scanned) = tokio::task::spawn_blocking(move || {
                        scan_client_configs_blocking(&home_scan)
                    })
                    .await
                    {
                        apply_scanned_client_configs(
                            scanned,
                            &mut watcher,
                            &mut watched_dirs,
                            &mut path_to_client,
                            &mut last_known_hashes,
                            &recent_writes,
                            &out_tx,
                            true,
                        );
                    }
                }
                _ = tick.tick(), if !pending.is_empty() => {
                    let now = Instant::now();
                    let ready: Vec<PathBuf> = pending
                        .iter()
                        .filter(|(_, ts)| now.duration_since(**ts) >= WATCHER_DEBOUNCE)
                        .map(|(p, _)| p.clone())
                        .collect();

                    for p in ready {
                        if recent_writes.is_in_flight(&p) {
                            pending.insert(p, now);
                            continue;
                        }
                        pending.remove(&p);
                        let Some(&client) = path_to_client.get(&p) else {
                            continue;
                        };
                        let cur_hash = if p.is_file() { sha256_file_hex(&p) } else { None };
                        let prev_hash = last_known_hashes.get(&p).cloned().flatten();
                        let changed = prev_hash != cur_hash;
                        last_known_hashes.insert(p.clone(), cur_hash.clone());
                        if !changed {
                            if let Some(ref sha) = cur_hash {
                                let _ = recent_writes.consume_recent_self_write(&p, sha);
                            }
                            continue;
                        }
                        if let Some(ref sha) = cur_hash {
                            if recent_writes.consume_recent_self_write(&p, sha) {
                                continue;
                            }
                        }
                        let _ = out_tx.send(ExternalConfigChange { client, path: p });
                    }
                }
            }
        }
    });

    Some(ConfigWatcherGuard { _task: task })
}

fn normalize_key_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            return canon_parent.join(name);
        }
    }
    path.to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_recent_writes_self_write_match_vs_external_hash_and_oneshot() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("mcp_config.json");
        fs::write(&file, "{}").unwrap();

        let rw = RecentWrites::new();
        rw.record(&file, "abc123".into());
        assert!(rw.is_recent_self_write(&file, "abc123"));
        assert!(!rw.is_recent_self_write(&file, "different-hash"));
        assert!(rw.consume_recent_self_write(&file, "abc123"));
        assert!(!rw.consume_recent_self_write(&file, "abc123"));
    }

    #[test]
    fn test_reconcile_detects_newly_installed_client_and_hash_drift() {
        let dir = TempDir::new().unwrap();
        let home = dir.path();
        let rw = RecentWrites::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut watcher = notify::recommended_watcher(|_| {}).unwrap();
        let mut watched_dirs = HashSet::new();
        let mut path_to_client = HashMap::new();
        let mut last_known = HashMap::new();

        // Initial baseline scan before ~/.codex exists.
        scan_client_configs_and_reconcile(
            home,
            &mut watcher,
            &mut watched_dirs,
            &mut path_to_client,
            &mut last_known,
            &rw,
            &tx,
            false,
        );
        assert!(rx.try_recv().is_err());

        // Later user installs Codex config in newly created directory.
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(&codex_cfg, "[mcp_servers.a]\ncommand = \"node\"\n").unwrap();

        scan_client_configs_and_reconcile(
            home,
            &mut watcher,
            &mut watched_dirs,
            &mut path_to_client,
            &mut last_known,
            &rw,
            &tx,
            true,
        );
        let ev = rx.try_recv().expect("should detect newly installed config");
        assert_eq!(ev.client, ClientId::Codex);
        assert!(watched_dirs.contains(&codex_dir));

        // Same content on second reconcile -> no duplicate emission.
        scan_client_configs_and_reconcile(
            home,
            &mut watcher,
            &mut watched_dirs,
            &mut path_to_client,
            &mut last_known,
            &rw,
            &tx,
            true,
        );
        assert!(rx.try_recv().is_err());

        // Daemon self-write suppressed once; subsequent external edit emitted.
        let new_bytes = b"[mcp_servers.a]\ncommand = \"node\"\nargs = [\"-v\"]\n";
        let sha = hex::encode(Sha256::digest(new_bytes));
        rw.record(&codex_cfg, sha);
        fs::write(&codex_cfg, new_bytes).unwrap();
        scan_client_configs_and_reconcile(
            home,
            &mut watcher,
            &mut watched_dirs,
            &mut path_to_client,
            &mut last_known,
            &rw,
            &tx,
            true,
        );
        assert!(rx.try_recv().is_err(), "self-write must be suppressed");
    }

    #[test]
    fn test_recent_writes_in_flight_guard_defers_reconcile_and_handles_new_file() {
        let dir = TempDir::new().unwrap();
        let home = dir.path();
        let codex_dir = home.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");

        let rw = RecentWrites::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut watcher = notify::recommended_watcher(|_| {}).unwrap();
        let mut watched_dirs = HashSet::new();
        let mut path_to_client = HashMap::new();
        let mut last_known = HashMap::new();

        // Baseline scan while config.toml does not yet exist.
        scan_client_configs_and_reconcile(
            home,
            &mut watcher,
            &mut watched_dirs,
            &mut path_to_client,
            &mut last_known,
            &rw,
            &tx,
            false,
        );

        // Begin in-flight self-write BEFORE file is created on disk.
        let guard = rw.record_in_flight(&codex_cfg);
        assert!(rw.is_in_flight(&codex_cfg));
        let bytes = b"[mcp_servers.a]\ncommand = \"node\"\n";
        fs::write(&codex_cfg, bytes).unwrap();
        assert!(
            rw.is_in_flight(&codex_cfg),
            "in-flight key must match both before and after file creation"
        );

        // Reconcile while write is still in flight must NOT emit a premature external change.
        scan_client_configs_and_reconcile(
            home,
            &mut watcher,
            &mut watched_dirs,
            &mut path_to_client,
            &mut last_known,
            &rw,
            &tx,
            true,
        );
        assert!(
            rx.try_recv().is_err(),
            "in-flight write must defer reconcile emission"
        );

        // Record final hash and drop guard -> next reconcile consumes self-write cleanly.
        let sha = hex::encode(Sha256::digest(bytes));
        rw.record(&codex_cfg, sha);
        drop(guard);
        assert!(!rw.is_in_flight(&codex_cfg));
        scan_client_configs_and_reconcile(
            home,
            &mut watcher,
            &mut watched_dirs,
            &mut path_to_client,
            &mut last_known,
            &rw,
            &tx,
            true,
        );
        assert!(
            rx.try_recv().is_err(),
            "completed self-write hash must be suppressed cleanly"
        );

        // External write occurring while another in-flight guard is held (with a different hash)
        // must STILL be detected once the guard drops.
        let guard2 = rw.record_in_flight(&codex_cfg);
        fs::write(&codex_cfg, b"[mcp_servers.a]\ncommand = \"python3\"\n").unwrap();
        scan_client_configs_and_reconcile(
            home,
            &mut watcher,
            &mut watched_dirs,
            &mut path_to_client,
            &mut last_known,
            &rw,
            &tx,
            true,
        );
        assert!(rx.try_recv().is_err());
        drop(guard2);
        scan_client_configs_and_reconcile(
            home,
            &mut watcher,
            &mut watched_dirs,
            &mut path_to_client,
            &mut last_known,
            &rw,
            &tx,
            true,
        );
        let ev = rx
            .try_recv()
            .expect("external edit with unmatched hash must emit after in-flight guard drops");
        assert_eq!(ev.client, ClientId::Codex);
    }
}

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
pub const WATCHER_DEBOUNCE: Duration = Duration::from_millis(200);

#[derive(Debug, Clone)]
struct RecentWriteEntry {
    sha256: String,
    recorded_at: Instant,
}

#[derive(Debug, Default, Clone)]
pub struct RecentWrites {
    entries: Arc<Mutex<HashMap<PathBuf, RecentWriteEntry>>>,
}

impl RecentWrites {
    pub fn new() -> Self {
        Self::default()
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
}

#[derive(Debug, Clone)]
pub struct ExternalConfigChange {
    pub client: ClientId,
    pub path: PathBuf,
}

pub struct ConfigWatcherGuard {
    _watcher: RecommendedWatcher,
    _task: tokio::task::JoinHandle<()>,
}

pub fn spawn_config_watcher(
    home: &Path,
    recent_writes: RecentWrites,
    out_tx: mpsc::UnboundedSender<ExternalConfigChange>,
) -> Option<ConfigWatcherGuard> {
    let locations = discover_client_configs(home);
    let mut path_to_client: HashMap<PathBuf, ClientId> = HashMap::new();
    let mut watch_dirs: HashSet<PathBuf> = HashSet::new();

    for loc in locations {
        let norm = normalize_key_path(&loc.path);
        path_to_client.insert(norm.clone(), loc.client);
        path_to_client.insert(loc.path.clone(), loc.client);
        if let Some(parent) = loc.path.parent() {
            if parent.is_dir() {
                watch_dirs.insert(parent.to_path_buf());
            }
        }
    }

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

    for dir in watch_dirs {
        let _ = watcher.watch(&dir, RecursiveMode::NonRecursive);
    }

    let task = tokio::spawn(async move {
        let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
        let mut tick = tokio::time::interval(Duration::from_millis(50));

        loop {
            tokio::select! {
                maybe_path = raw_rx.recv() => {
                    let Some(path) = maybe_path else { break; };
                    let norm = normalize_key_path(&path);
                    if path_to_client.contains_key(&norm) || path_to_client.contains_key(&path) {
                        pending.insert(norm, Instant::now());
                    }
                }
                _ = tick.tick() => {
                    if pending.is_empty() {
                        continue;
                    }
                    let now = Instant::now();
                    let ready: Vec<PathBuf> = pending
                        .iter()
                        .filter(|(_, ts)| now.duration_since(**ts) >= WATCHER_DEBOUNCE)
                        .map(|(p, _)| p.clone())
                        .collect();

                    for p in ready {
                        pending.remove(&p);
                        let Some(&client) = path_to_client.get(&p) else {
                            continue;
                        };
                        let sha = fs::read(&p)
                            .map(|b| hex::encode(Sha256::digest(&b)))
                            .unwrap_or_default();
                        if !sha.is_empty() && recent_writes.is_recent_self_write(&p, &sha) {
                            continue;
                        }
                        let _ = out_tx.send(ExternalConfigChange { client, path: p });
                    }
                }
            }
        }
    });

    Some(ConfigWatcherGuard {
        _watcher: watcher,
        _task: task,
    })
}

fn normalize_key_path(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_recent_writes_self_write_match_vs_external_hash() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("mcp_config.json");
        fs::write(&file, "{}").unwrap();

        let rw = RecentWrites::new();
        rw.record(&file, "abc123".into());
        assert!(rw.is_recent_self_write(&file, "abc123"));
        assert!(!rw.is_recent_self_write(&file, "different-hash"));
    }
}

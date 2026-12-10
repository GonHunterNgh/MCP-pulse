use std::collections::{HashMap, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_KILLS_PER_WINDOW: usize = 3;
pub const WINDOW_SECS: i64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed { recent_kills: usize },
    LockedHostManaged,
}

#[derive(Debug, Default)]
pub struct CircuitBreaker {
    recent_by_server: HashMap<String, VecDeque<i64>>,
    locked: HashMap<String, i64>,
}

impl CircuitBreaker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_kill(&mut self, server_key: &str) -> BreakerState {
        self.record_kill_at(server_key, now_epoch_secs())
    }

    pub fn record_kill_at(&mut self, server_key: &str, now_secs: i64) -> BreakerState {
        if self.locked.contains_key(server_key) {
            return BreakerState::LockedHostManaged;
        }

        let cutoff = now_secs.saturating_sub(WINDOW_SECS);
        let q = self
            .recent_by_server
            .entry(server_key.to_string())
            .or_default();
        while q.front().is_some_and(|&ts| ts < cutoff) {
            q.pop_front();
        }
        q.push_back(now_secs);

        if q.len() > MAX_KILLS_PER_WINDOW {
            self.locked.insert(server_key.to_string(), now_secs);
            BreakerState::LockedHostManaged
        } else {
            BreakerState::Closed {
                recent_kills: q.len(),
            }
        }
    }

    pub fn state(&self, server_key: &str) -> BreakerState {
        self.state_at(server_key, now_epoch_secs())
    }

    pub fn state_at(&self, server_key: &str, now_secs: i64) -> BreakerState {
        if self.locked.contains_key(server_key) {
            return BreakerState::LockedHostManaged;
        }
        let cutoff = now_secs.saturating_sub(WINDOW_SECS);
        let recent_kills = self
            .recent_by_server
            .get(server_key)
            .map(|q| q.iter().filter(|&&ts| ts >= cutoff).count())
            .unwrap_or(0);
        BreakerState::Closed { recent_kills }
    }

    pub fn is_locked(&self, server_key: &str) -> bool {
        self.locked.contains_key(server_key)
    }

    pub fn reset(&mut self, server_key: &str) {
        self.locked.remove(server_key);
        self.recent_by_server.remove(server_key);
    }

    pub fn locked_servers(&self) -> Vec<String> {
        let mut out: Vec<String> = self.locked.keys().cloned().collect();
        out.sort();
        out
    }
}

fn now_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

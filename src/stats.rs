use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::{atomic::AtomicU64, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

pub const LOG_CAPACITY: usize = 300;
pub const HISTORY_CAPACITY: usize = 1440; // 24 h bei 1 Punkt pro Minute

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Serialize, Clone)]
pub struct LogEntry {
    pub t: u64,
    pub client: String,
    pub method: String,
    pub host: String,
    pub path: String,
    pub range: Option<String>,
    pub status: u16,
    pub cache: String,
    pub bytes: u64,
}

#[derive(Serialize, Clone, Copy)]
pub struct HistPoint {
    pub t: u64,
    pub served: u64,
    pub fetched: u64,
}

#[derive(Serialize, Clone, Copy)]
pub struct SweepInfo {
    pub t: u64,
    pub evicted_objects: u64,
    pub evicted_bytes: u64,
}

#[derive(Default)]
pub struct Stats {
    pub started: u64,
    pub requests: AtomicU64,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub bypass: AtomicU64,
    pub denied: AtomicU64,
    pub errors: AtomicU64,
    pub bytes_served: AtomicU64,
    pub bytes_fetched: AtomicU64,
    pub active_fetches: AtomicU64,
    pub cache_bytes: AtomicU64,
    pub cache_objects: AtomicU64,
    pub log: Mutex<VecDeque<LogEntry>>,
    pub history: Mutex<VecDeque<HistPoint>>,
    pub last_sweep: Mutex<Option<SweepInfo>>,
}

impl Stats {
    pub fn new() -> Self {
        Self {
            started: now_secs(),
            ..Default::default()
        }
    }

    pub fn push_log(&self, e: LogEntry) {
        let mut l = self.log.lock().unwrap();
        if l.len() >= LOG_CAPACITY {
            l.pop_front();
        }
        l.push_back(e);
    }

    pub fn push_history(&self, p: HistPoint) {
        let mut h = self.history.lock().unwrap();
        if h.len() >= HISTORY_CAPACITY {
            h.pop_front();
        }
        h.push_back(p);
    }
}

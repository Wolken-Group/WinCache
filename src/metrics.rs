//! Metriken und Statistiken.
//!
//! Der heiße Pfad (eine Anfrage) schickt nur ein kleines Ereignis über einen begrenzten Kanal (`try_send`, nie blockierend).
//! Ein Aggregator fasst die Ereignisse im Speicher zusammen (je Minute, je Client und Stunde, je Host und Stunde, je Objekt
//! und Tag) und schreibt sie alle paar Sekunden gebündelt in PostgreSQL. Ist die Datenbank kurz nicht erreichbar, bleiben
//! die Werte im Speicher und werden beim nächsten Versuch nachgetragen. Auch bei 3000 Clients entstehen so nur wenige
//! hundert Zeilenänderungen pro Schreibvorgang.

use crate::{
    db::{db_error_text, Db},
    settings::Hub,
};
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc;

pub const RECENT_CAPACITY: usize = 300;
const EVENT_QUEUE: usize = 65_536;
const FLUSH_SECS: u64 = 5;
const MAX_LOG_ROWS: usize = 20_000;
const MAX_OBJECT_ROWS: usize = 20_000;
const MAX_BACKLOG_MINUTES: i64 = 6 * 60;

/// Obergrenzen der Latenzklassen in Millisekunden (letzte Klasse: darüber)
pub const LAT_EDGES_MS: [u32; 13] = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10_000];
pub const LAT_BUCKETS: usize = LAT_EDGES_MS.len() + 1;

pub fn lat_bucket(ms: u32) -> usize {
    LAT_EDGES_MS
        .iter()
        .position(|&e| ms <= e)
        .unwrap_or(LAT_EDGES_MS.len())
}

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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Hit,
    Miss,
    Bypass,
    Denied,
    Error,
    Other,
}

impl Kind {
    pub fn from_header(h: &str) -> Self {
        match h {
            "HIT" => Kind::Hit,
            "MISS" => Kind::Miss,
            "BYPASS" => Kind::Bypass,
            "DENIED" => Kind::Denied,
            "ERROR" => Kind::Error,
            _ => Kind::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Hit => "HIT",
            Kind::Miss => "MISS",
            Kind::Bypass => "BYPASS",
            Kind::Denied => "DENIED",
            Kind::Error => "ERROR",
            Kind::Other => "-",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ReqEvent {
    pub ts: SystemTime,
    pub client: IpAddr,
    pub method: String,
    pub host: String,
    pub path: String,
    pub range: Option<String>,
    pub status: u16,
    pub kind: Kind,
    pub bytes: u64,
    pub ttfb_ms: u32,
    pub ms: u32,
    /// Objektschlüssel und Gesamtgröße (nur bei gecachten Objekten)
    pub object: Option<(String, u64)>,
}

pub enum Event {
    Request(Box<ReqEvent>),
    Upstream { host: String, bytes: u64 },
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
    pub ttfb_ms: u32,
    pub ms: u32,
}

#[derive(Serialize, Clone, Copy)]
pub struct SweepInfo {
    pub t: u64,
    pub evicted_objects: u64,
    pub evicted_bytes: u64,
}

pub struct Metrics {
    pub started: u64,
    pub requests: AtomicU64,
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub bypass: AtomicU64,
    pub denied: AtomicU64,
    pub errors: AtomicU64,
    pub bytes_served: AtomicU64,
    pub bytes_hit: AtomicU64,
    pub bytes_upstream: AtomicU64,
    pub active_requests: AtomicU64,
    pub active_conns: AtomicU64,
    pub active_fetches: AtomicU64,
    pub cache_bytes: AtomicU64,
    pub cache_objects: AtomicU64,
    pub dropped_events: AtomicU64,
    pub conn_rejected: AtomicU64,
    pub flush_errors: AtomicU64,
    pub last_flush_ok: AtomicU64,
    pub recent: Mutex<VecDeque<LogEntry>>,
    pub last_sweep: Mutex<Option<SweepInfo>>,
    pub last_flush_error: Mutex<Option<String>>,
    tx: mpsc::Sender<Event>,
}

impl Metrics {
    pub fn new() -> (Arc<Self>, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE);
        (
            Arc::new(Self {
                started: now_secs(),
                requests: 0.into(),
                hits: 0.into(),
                misses: 0.into(),
                bypass: 0.into(),
                denied: 0.into(),
                errors: 0.into(),
                bytes_served: 0.into(),
                bytes_hit: 0.into(),
                bytes_upstream: 0.into(),
                active_requests: 0.into(),
                active_conns: 0.into(),
                active_fetches: 0.into(),
                cache_bytes: 0.into(),
                cache_objects: 0.into(),
                dropped_events: 0.into(),
                conn_rejected: 0.into(),
                flush_errors: 0.into(),
                last_flush_ok: 0.into(),
                recent: Mutex::new(VecDeque::with_capacity(RECENT_CAPACITY)),
                last_sweep: Mutex::new(None),
                last_flush_error: Mutex::new(None),
                tx,
            }),
            rx,
        )
    }

    fn send(&self, e: Event) {
        if self.tx.try_send(e).is_err() {
            self.dropped_events.fetch_add(1, Relaxed);
        }
    }

    /// Bytes, die vom Ursprungsserver geladen wurden
    pub fn upstream(&self, host: &str, bytes: u64) {
        self.bytes_upstream.fetch_add(bytes, Relaxed);
        self.send(Event::Upstream {
            host: host.to_string(),
            bytes,
        });
    }

    fn record(&self, e: ReqEvent) {
        self.requests.fetch_add(1, Relaxed);
        match e.kind {
            Kind::Hit => {
                self.hits.fetch_add(1, Relaxed);
                self.bytes_hit.fetch_add(e.bytes, Relaxed);
            }
            Kind::Miss => {
                self.misses.fetch_add(1, Relaxed);
            }
            Kind::Bypass => {
                self.bypass.fetch_add(1, Relaxed);
                self.bytes_upstream.fetch_add(e.bytes, Relaxed);
            }
            Kind::Denied => {
                self.denied.fetch_add(1, Relaxed);
            }
            Kind::Error => {
                self.errors.fetch_add(1, Relaxed);
            }
            Kind::Other => {}
        }
        self.bytes_served.fetch_add(e.bytes, Relaxed);
        {
            let mut r = self.recent.lock().unwrap();
            if r.len() >= RECENT_CAPACITY {
                r.pop_front();
            }
            r.push_back(LogEntry {
                t: e.ts
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or(0),
                client: e.client.to_string(),
                method: e.method.clone(),
                host: e.host.clone(),
                path: e.path.clone(),
                range: e.range.clone(),
                status: e.status,
                cache: e.kind.as_str().to_string(),
                bytes: e.bytes,
                ttfb_ms: e.ttfb_ms,
                ms: e.ms,
            });
        }
        self.send(Event::Request(Box::new(e)));
    }
}

// ---------------------------------------------------------------------------
// Antwortkörper mit Auswertung am Ende
// ---------------------------------------------------------------------------

/// Beschreibung einer Anfrage, aus der am Ende der Antwort das Ereignis entsteht.
pub struct Recorder {
    pub metrics: Arc<Metrics>,
    pub start: Instant,
    pub ts: SystemTime,
    pub client: IpAddr,
    pub method: String,
    pub host: String,
    pub path: String,
    pub range: Option<String>,
    pub status: u16,
    pub kind: Kind,
    pub object: Option<(String, u64)>,
    /// Wird vom Antwort-Datenstrom gesetzt, wenn das Laden eines Slices scheitert
    pub failed: Arc<std::sync::atomic::AtomicBool>,
}

pub struct GuardedBody {
    inner: crate::proxy::Body,
    rec: Option<Recorder>,
    bytes: u64,
    ttfb: Option<u32>,
}

impl GuardedBody {
    pub fn new(inner: crate::proxy::Body, rec: Recorder) -> Self {
        rec.metrics.active_requests.fetch_add(1, Relaxed);
        Self {
            inner,
            rec: Some(rec),
            bytes: 0,
            ttfb: None,
        }
    }
}

impl HttpBody for GuardedBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = &mut *self;
        let r = Pin::new(&mut this.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &r {
            if let Some(d) = frame.data_ref() {
                this.bytes += d.len() as u64;
                if this.ttfb.is_none() {
                    if let Some(rec) = &this.rec {
                        this.ttfb =
                            Some(rec.start.elapsed().as_millis().min(u32::MAX as u128) as u32);
                    }
                }
            }
        }
        r
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for GuardedBody {
    fn drop(&mut self) {
        if let Some(rec) = self.rec.take() {
            rec.metrics.active_requests.fetch_sub(1, Relaxed);
            let ms = rec.start.elapsed().as_millis().min(u32::MAX as u128) as u32;
            let m = rec.metrics.clone();
            m.record(ReqEvent {
                ts: rec.ts,
                client: rec.client,
                method: rec.method,
                host: rec.host,
                path: rec.path,
                range: rec.range,
                status: rec.status,
                kind: if rec.failed.load(Relaxed) {
                    Kind::Error
                } else {
                    rec.kind
                },
                bytes: self.bytes,
                ttfb_ms: self.ttfb.unwrap_or(ms),
                ms,
                object: rec.object,
            });
        }
    }
}

// ---------------------------------------------------------------------------
// Aggregation
// ---------------------------------------------------------------------------

#[derive(Default, Clone)]
struct Minute {
    requests: i32,
    hits: i32,
    misses: i32,
    bypass: i32,
    denied: i32,
    errors: i32,
    bytes_served: i64,
    bytes_hit: i64,
    bytes_up: i64,
    max_active: i32,
    lat: [i32; LAT_BUCKETS],
}

#[derive(Default, Clone)]
struct Cli {
    requests: i32,
    hits: i32,
    misses: i32,
    bypass: i32,
    errors: i32,
    bytes_served: i64,
    bytes_hit: i64,
    last_seen: Option<SystemTime>,
}

#[derive(Default, Clone)]
struct Hst {
    requests: i32,
    hits: i32,
    misses: i32,
    bypass: i32,
    errors: i32,
    bytes_served: i64,
    bytes_hit: i64,
    bytes_up: i64,
}

#[derive(Default, Clone)]
struct Obj {
    host: String,
    path: String,
    size: i64,
    requests: i32,
    hits: i32,
    bytes: i64,
}

#[derive(Default)]
struct Agg {
    minutes: BTreeMap<i64, Minute>,
    clients: HashMap<(i64, IpAddr), Cli>,
    hosts: HashMap<(i64, String), Hst>,
    objects: HashMap<(i64, String), Obj>,
    rows: Vec<ReqEvent>,
}

fn secs_of(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn st(secs: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64)
}

impl Agg {
    fn is_empty(&self) -> bool {
        self.minutes.is_empty()
            && self.clients.is_empty()
            && self.hosts.is_empty()
            && self.objects.is_empty()
            && self.rows.is_empty()
    }

    fn add_request(&mut self, e: ReqEvent, log_mode: &str) {
        let t = secs_of(e.ts);
        let (min, hour, day) = (t / 60 * 60, t / 3600 * 3600, t / 86_400 * 86_400);
        let bytes = e.bytes as i64;
        let hit_bytes = if e.kind == Kind::Hit { bytes } else { 0 };

        let m = self.minutes.entry(min).or_default();
        m.requests += 1;
        m.bytes_served += bytes;
        m.bytes_hit += hit_bytes;
        match e.kind {
            Kind::Hit => m.hits += 1,
            Kind::Miss => m.misses += 1,
            Kind::Bypass => {
                m.bypass += 1;
                m.bytes_up += bytes;
            }
            Kind::Denied => m.denied += 1,
            Kind::Error => m.errors += 1,
            Kind::Other => {}
        }
        if !matches!(e.kind, Kind::Denied | Kind::Error) {
            m.lat[lat_bucket(e.ttfb_ms)] += 1;
        }

        let c = self.clients.entry((hour, e.client)).or_default();
        c.requests += 1;
        c.bytes_served += bytes;
        c.bytes_hit += hit_bytes;
        match e.kind {
            Kind::Hit => c.hits += 1,
            Kind::Miss => c.misses += 1,
            Kind::Bypass => c.bypass += 1,
            Kind::Error | Kind::Denied => c.errors += 1,
            Kind::Other => {}
        }
        c.last_seen = Some(c.last_seen.map_or(e.ts, |o| o.max(e.ts)));

        if !e.host.is_empty() {
            let h = self.hosts.entry((hour, e.host.clone())).or_default();
            h.requests += 1;
            h.bytes_served += bytes;
            h.bytes_hit += hit_bytes;
            match e.kind {
                Kind::Hit => h.hits += 1,
                Kind::Miss => h.misses += 1,
                Kind::Bypass => {
                    h.bypass += 1;
                    h.bytes_up += bytes;
                }
                Kind::Error | Kind::Denied => h.errors += 1,
                Kind::Other => {}
            }
        }

        if let Some((key, size)) = &e.object {
            let k = (day, key.clone());
            if self.objects.contains_key(&k) || self.objects.len() < MAX_OBJECT_ROWS {
                let o = self.objects.entry(k).or_default();
                if o.host.is_empty() {
                    o.host = e.host.clone();
                    o.path = e.path.clone();
                }
                o.size = *size as i64;
                o.requests += 1;
                o.bytes += bytes;
                if e.kind == Kind::Hit {
                    o.hits += 1;
                }
            }
        }

        let keep = match log_mode {
            "all" => true,
            "nonhits" => e.kind != Kind::Hit,
            "errors" => matches!(e.kind, Kind::Error | Kind::Denied) || e.status >= 400,
            _ => false,
        };
        if keep && self.rows.len() < MAX_LOG_ROWS {
            self.rows.push(e);
        }
    }

    fn add_upstream(&mut self, host: &str, bytes: u64, now: SystemTime) {
        let t = secs_of(now);
        let b = bytes as i64;
        self.minutes.entry(t / 60 * 60).or_default().bytes_up += b;
        self.hosts
            .entry((t / 3600 * 3600, host.to_string()))
            .or_default()
            .bytes_up += b;
    }

    /// Nicht geschriebene Werte zurück in den Speicher legen (Datenbank war nicht erreichbar).
    fn merge(&mut self, o: Agg) {
        for (k, v) in o.minutes {
            let m = self.minutes.entry(k).or_default();
            m.requests += v.requests;
            m.hits += v.hits;
            m.misses += v.misses;
            m.bypass += v.bypass;
            m.denied += v.denied;
            m.errors += v.errors;
            m.bytes_served += v.bytes_served;
            m.bytes_hit += v.bytes_hit;
            m.bytes_up += v.bytes_up;
            m.max_active = m.max_active.max(v.max_active);
            for i in 0..LAT_BUCKETS {
                m.lat[i] += v.lat[i];
            }
        }
        for (k, v) in o.clients {
            let c = self.clients.entry(k).or_default();
            c.requests += v.requests;
            c.hits += v.hits;
            c.misses += v.misses;
            c.bypass += v.bypass;
            c.errors += v.errors;
            c.bytes_served += v.bytes_served;
            c.bytes_hit += v.bytes_hit;
            c.last_seen = c.last_seen.max(v.last_seen);
        }
        for (k, v) in o.hosts {
            let h = self.hosts.entry(k).or_default();
            h.requests += v.requests;
            h.hits += v.hits;
            h.misses += v.misses;
            h.bypass += v.bypass;
            h.errors += v.errors;
            h.bytes_served += v.bytes_served;
            h.bytes_hit += v.bytes_hit;
            h.bytes_up += v.bytes_up;
        }
        for (k, v) in o.objects {
            if self.objects.contains_key(&k) || self.objects.len() < MAX_OBJECT_ROWS {
                let x = self.objects.entry(k).or_default();
                if x.host.is_empty() {
                    x.host = v.host;
                    x.path = v.path;
                }
                x.size = v.size;
                x.requests += v.requests;
                x.hits += v.hits;
                x.bytes += v.bytes;
            }
        }
        let room = MAX_LOG_ROWS.saturating_sub(self.rows.len());
        self.rows.extend(o.rows.into_iter().take(room));
    }

    /// Sehr alte, nie geschriebene Minuten verwerfen (verhindert unbegrenztes Wachstum bei langem Datenbankausfall)
    fn trim_backlog(&mut self, now: i64) {
        let limit = now - MAX_BACKLOG_MINUTES * 60;
        self.minutes.retain(|k, _| *k >= limit);
        self.clients.retain(|(h, _), _| *h >= limit - 3600);
        self.hosts.retain(|(h, _), _| *h >= limit - 3600);
        let day_limit = limit - 86_400;
        self.objects.retain(|(d, _), _| *d >= day_limit);
        self.rows.retain(|r| secs_of(r.ts) >= limit);
    }
}

async fn write_batch(
    db: &Db,
    a: &Agg,
    last_partition_day: &mut i64,
    keep_days: i32,
) -> anyhow::Result<()> {
    use anyhow::anyhow;
    let mut c = db
        .get()
        .await
        .map_err(|e| anyhow!("Datenbank nicht erreichbar: {e}"))?;
    let map_err = |e: tokio_postgres::Error| anyhow!("{}", db_error_text(&e));

    // Minutenwerte
    if !a.minutes.is_empty() {
        let tx = c.transaction().await.map_err(map_err)?;
        let ts: Vec<SystemTime> = a.minutes.keys().map(|k| st(*k)).collect();
        let v = |f: &dyn Fn(&Minute) -> i32| a.minutes.values().map(f).collect::<Vec<i32>>();
        let w = |f: &dyn Fn(&Minute) -> i64| a.minutes.values().map(f).collect::<Vec<i64>>();
        tx.execute(
            "INSERT INTO metrics_minute (ts, requests, hits, misses, bypass, denied, errors, bytes_served, bytes_hit, bytes_upstream, max_active)
             SELECT * FROM UNNEST($1::timestamptz[], $2::int[], $3::int[], $4::int[], $5::int[], $6::int[], $7::int[], $8::bigint[], $9::bigint[], $10::bigint[], $11::int[])
             ON CONFLICT (ts) DO UPDATE SET
               requests = metrics_minute.requests + EXCLUDED.requests,
               hits = metrics_minute.hits + EXCLUDED.hits,
               misses = metrics_minute.misses + EXCLUDED.misses,
               bypass = metrics_minute.bypass + EXCLUDED.bypass,
               denied = metrics_minute.denied + EXCLUDED.denied,
               errors = metrics_minute.errors + EXCLUDED.errors,
               bytes_served = metrics_minute.bytes_served + EXCLUDED.bytes_served,
               bytes_hit = metrics_minute.bytes_hit + EXCLUDED.bytes_hit,
               bytes_upstream = metrics_minute.bytes_upstream + EXCLUDED.bytes_upstream,
               max_active = GREATEST(metrics_minute.max_active, EXCLUDED.max_active)",
            &[
                &ts,
                &v(&|m| m.requests),
                &v(&|m| m.hits),
                &v(&|m| m.misses),
                &v(&|m| m.bypass),
                &v(&|m| m.denied),
                &v(&|m| m.errors),
                &w(&|m| m.bytes_served),
                &w(&|m| m.bytes_hit),
                &w(&|m| m.bytes_up),
                &v(&|m| m.max_active),
            ],
        )
        .await
        .map_err(map_err)?;

        let (mut lts, mut lb, mut ln) = (Vec::new(), Vec::new(), Vec::new());
        for (k, m) in &a.minutes {
            for (i, n) in m.lat.iter().enumerate() {
                if *n > 0 {
                    lts.push(st(*k));
                    lb.push(i as i16);
                    ln.push(*n);
                }
            }
        }
        if !lts.is_empty() {
            tx.execute(
                "INSERT INTO latency_minute (ts, bucket, n)
                 SELECT * FROM UNNEST($1::timestamptz[], $2::smallint[], $3::int[])
                 ON CONFLICT (ts, bucket) DO UPDATE SET n = latency_minute.n + EXCLUDED.n",
                &[&lts, &lb, &ln],
            )
            .await
            .map_err(map_err)?;
        }
        tx.commit().await.map_err(map_err)?;
    }

    // Clients
    if !a.clients.is_empty() {
        let hours: Vec<SystemTime> = a.clients.keys().map(|(h, _)| st(*h)).collect();
        let ips: Vec<IpAddr> = a.clients.keys().map(|(_, ip)| *ip).collect();
        let v = |f: &dyn Fn(&Cli) -> i32| a.clients.values().map(f).collect::<Vec<i32>>();
        let w = |f: &dyn Fn(&Cli) -> i64| a.clients.values().map(f).collect::<Vec<i64>>();
        let seen: Vec<SystemTime> = a
            .clients
            .values()
            .map(|c| c.last_seen.unwrap_or(UNIX_EPOCH))
            .collect();
        c.execute(
            "INSERT INTO client_hourly (hour, client, requests, hits, misses, bypass, errors, bytes_served, bytes_hit, last_seen)
             SELECT * FROM UNNEST($1::timestamptz[], $2::inet[], $3::int[], $4::int[], $5::int[], $6::int[], $7::int[], $8::bigint[], $9::bigint[], $10::timestamptz[])
             ON CONFLICT (hour, client) DO UPDATE SET
               requests = client_hourly.requests + EXCLUDED.requests,
               hits = client_hourly.hits + EXCLUDED.hits,
               misses = client_hourly.misses + EXCLUDED.misses,
               bypass = client_hourly.bypass + EXCLUDED.bypass,
               errors = client_hourly.errors + EXCLUDED.errors,
               bytes_served = client_hourly.bytes_served + EXCLUDED.bytes_served,
               bytes_hit = client_hourly.bytes_hit + EXCLUDED.bytes_hit,
               last_seen = GREATEST(client_hourly.last_seen, EXCLUDED.last_seen)",
            &[
                &hours,
                &ips,
                &v(&|c| c.requests),
                &v(&|c| c.hits),
                &v(&|c| c.misses),
                &v(&|c| c.bypass),
                &v(&|c| c.errors),
                &w(&|c| c.bytes_served),
                &w(&|c| c.bytes_hit),
                &seen,
            ],
        )
        .await
        .map_err(map_err)?;
    }

    // Hosts
    if !a.hosts.is_empty() {
        let hours: Vec<SystemTime> = a.hosts.keys().map(|(h, _)| st(*h)).collect();
        let names: Vec<String> = a.hosts.keys().map(|(_, n)| n.clone()).collect();
        let v = |f: &dyn Fn(&Hst) -> i32| a.hosts.values().map(f).collect::<Vec<i32>>();
        let w = |f: &dyn Fn(&Hst) -> i64| a.hosts.values().map(f).collect::<Vec<i64>>();
        c.execute(
            "INSERT INTO host_hourly (hour, host, requests, hits, misses, bypass, errors, bytes_served, bytes_hit, bytes_upstream)
             SELECT * FROM UNNEST($1::timestamptz[], $2::text[], $3::int[], $4::int[], $5::int[], $6::int[], $7::int[], $8::bigint[], $9::bigint[], $10::bigint[])
             ON CONFLICT (hour, host) DO UPDATE SET
               requests = host_hourly.requests + EXCLUDED.requests,
               hits = host_hourly.hits + EXCLUDED.hits,
               misses = host_hourly.misses + EXCLUDED.misses,
               bypass = host_hourly.bypass + EXCLUDED.bypass,
               errors = host_hourly.errors + EXCLUDED.errors,
               bytes_served = host_hourly.bytes_served + EXCLUDED.bytes_served,
               bytes_hit = host_hourly.bytes_hit + EXCLUDED.bytes_hit,
               bytes_upstream = host_hourly.bytes_upstream + EXCLUDED.bytes_upstream",
            &[
                &hours,
                &names,
                &v(&|h| h.requests),
                &v(&|h| h.hits),
                &v(&|h| h.misses),
                &v(&|h| h.bypass),
                &v(&|h| h.errors),
                &w(&|h| h.bytes_served),
                &w(&|h| h.bytes_hit),
                &w(&|h| h.bytes_up),
            ],
        )
        .await
        .map_err(map_err)?;
    }

    // Objekte
    if !a.objects.is_empty() {
        let days: Vec<SystemTime> = a.objects.keys().map(|(d, _)| st(*d)).collect();
        let keys: Vec<String> = a.objects.keys().map(|(_, k)| k.clone()).collect();
        let hosts: Vec<String> = a.objects.values().map(|o| o.host.clone()).collect();
        let paths: Vec<String> = a.objects.values().map(|o| o.path.clone()).collect();
        let sizes: Vec<i64> = a.objects.values().map(|o| o.size).collect();
        let reqs: Vec<i32> = a.objects.values().map(|o| o.requests).collect();
        let hits: Vec<i32> = a.objects.values().map(|o| o.hits).collect();
        let bytes: Vec<i64> = a.objects.values().map(|o| o.bytes).collect();
        c.execute(
            "INSERT INTO object_daily (day, key, host, path, size, requests, hits, bytes_served)
             SELECT d::date, k, h, p, s, r, t, b FROM UNNEST($1::timestamptz[], $2::text[], $3::text[], $4::text[], $5::bigint[], $6::int[], $7::int[], $8::bigint[]) AS u(d, k, h, p, s, r, t, b)
             ON CONFLICT (day, key) DO UPDATE SET
               size = EXCLUDED.size,
               requests = object_daily.requests + EXCLUDED.requests,
               hits = object_daily.hits + EXCLUDED.hits,
               bytes_served = object_daily.bytes_served + EXCLUDED.bytes_served",
            &[&days, &keys, &hosts, &paths, &sizes, &reqs, &hits, &bytes],
        )
        .await
        .map_err(map_err)?;
    }

    // Anfrageprotokoll
    if !a.rows.is_empty() {
        let today = secs_of(SystemTime::now()) / 86_400;
        if *last_partition_day != today {
            c.execute("SELECT wc_maintain_request_log($1)", &[&keep_days])
                .await
                .map_err(map_err)?;
            *last_partition_day = today;
        }
        let floor = st((today - 1) * 86_400);
        let rows: Vec<&ReqEvent> = a.rows.iter().filter(|r| r.ts >= floor).collect();
        if !rows.is_empty() {
            let ts: Vec<SystemTime> = rows.iter().map(|r| r.ts).collect();
            let client: Vec<IpAddr> = rows.iter().map(|r| r.client).collect();
            let method: Vec<&str> = rows.iter().map(|r| r.method.as_str()).collect();
            let host: Vec<&str> = rows.iter().map(|r| r.host.as_str()).collect();
            let path: Vec<&str> = rows.iter().map(|r| r.path.as_str()).collect();
            let range: Vec<Option<&str>> = rows.iter().map(|r| r.range.as_deref()).collect();
            let status: Vec<i16> = rows.iter().map(|r| r.status as i16).collect();
            let cache: Vec<&str> = rows.iter().map(|r| r.kind.as_str()).collect();
            let bytes: Vec<i64> = rows.iter().map(|r| r.bytes as i64).collect();
            let ttfb: Vec<i32> = rows.iter().map(|r| r.ttfb_ms as i32).collect();
            let ms: Vec<i32> = rows.iter().map(|r| r.ms as i32).collect();
            c.execute(
                "INSERT INTO request_log (ts, client, method, host, path, byte_range, status, cache, bytes, ttfb_ms, ms)
                 SELECT * FROM UNNEST($1::timestamptz[], $2::inet[], $3::text[], $4::text[], $5::text[], $6::text[], $7::smallint[], $8::text[], $9::bigint[], $10::int[], $11::int[])",
                &[&ts, &client, &method, &host, &path, &range, &status, &cache, &bytes, &ttfb, &ms],
            )
            .await
            .map_err(map_err)?;
        }
    }
    Ok(())
}

/// Aggregator und Schreiber. Läuft bis zum Beenden (oder bis der Kanal geschlossen wird) und schreibt dann noch einmal.
pub async fn run_aggregator(
    m: Arc<Metrics>,
    mut rx: mpsc::Receiver<Event>,
    hub: Arc<Hub>,
    db: Db,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let mut agg = Agg::default();
    let mut tick = tokio::time::interval(Duration::from_secs(FLUSH_SECS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut mode = hub.get().s.request_log.clone();
    let mut keep_days = hub.get().s.retain_requests_days as i32;
    let mut last_partition_day = 0i64;
    let mut open = true;
    while open {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some(Event::Request(e)) => agg.add_request(*e, &mode),
                Some(Event::Upstream { host, bytes }) => agg.add_upstream(&host, bytes, SystemTime::now()),
                None => open = false,
            },
            _ = shutdown.cancelled() => {
                open = false;
                while let Ok(ev) = rx.try_recv() {
                    match ev {
                        Event::Request(e) => agg.add_request(*e, &mode),
                        Event::Upstream { host, bytes } => agg.add_upstream(&host, bytes, SystemTime::now()),
                    }
                }
            }
            _ = tick.tick() => {
                let snap = hub.get();
                mode = snap.s.request_log.clone();
                keep_days = snap.s.retain_requests_days as i32;
                // gleichzeitige Verbindungen als Spitzenwert der laufenden Minute
                let now = secs_of(SystemTime::now());
                let active = m.active_conns.load(Relaxed).min(i32::MAX as u64) as i32;
                let e = agg.minutes.entry(now / 60 * 60).or_default();
                e.max_active = e.max_active.max(active);
                // Rest der Warteschlange vorher abholen
                while let Ok(ev) = rx.try_recv() {
                    match ev {
                        Event::Request(e) => agg.add_request(*e, &mode),
                        Event::Upstream { host, bytes } => agg.add_upstream(&host, bytes, SystemTime::now()),
                    }
                }
                flush(&m, &db, &mut agg, &mut last_partition_day, keep_days).await;
            }
        }
    }
    flush(&m, &db, &mut agg, &mut last_partition_day, keep_days).await;
}

async fn flush(m: &Metrics, db: &Db, agg: &mut Agg, last_partition_day: &mut i64, keep_days: i32) {
    if agg.is_empty() {
        return;
    }
    let batch = std::mem::take(agg);
    match write_batch(db, &batch, last_partition_day, keep_days).await {
        Ok(()) => {
            m.last_flush_ok.store(now_secs(), Relaxed);
            *m.last_flush_error.lock().unwrap() = None;
        }
        Err(e) => {
            let n = m.flush_errors.fetch_add(1, Relaxed) + 1;
            let text = format!("{e:#}");
            if n == 1 || n % 12 == 0 {
                tracing::warn!("Statistik konnte nicht in die Datenbank geschrieben werden (Versuch {n}): {text}");
            }
            *m.last_flush_error.lock().unwrap() = Some(text);
            agg.merge(batch);
            agg.trim_backlog(secs_of(SystemTime::now()));
        }
    }
}

/// Löscht abgelaufene Daten und legt Partitionen an (beim Start und danach stündlich).
pub async fn run_maintenance(hub: Arc<Hub>, db: Db) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        if let Err(e) = maintain(&hub, &db).await {
            tracing::warn!("Datenpflege fehlgeschlagen: {e:#}");
        }
    }
}

pub async fn maintain(hub: &Hub, db: &Db) -> anyhow::Result<()> {
    use anyhow::anyhow;
    let s = hub.get().s.clone();
    let c = db
        .get()
        .await
        .map_err(|e| anyhow!("Datenbank nicht erreichbar: {e}"))?;
    let me = |e: tokio_postgres::Error| anyhow!("{}", db_error_text(&e));
    let keep = s.retain_requests_days as i32;
    c.execute("SELECT wc_maintain_request_log($1)", &[&keep])
        .await
        .map_err(me)?;
    let minute = format!("{} days", s.retain_minute_days);
    let detail = format!("{} days", s.retain_detail_days);
    let logs = format!("{} days", s.retain_log_days);
    for (sql, iv) in [
        (
            "DELETE FROM metrics_minute WHERE ts < now() - $1::text::interval",
            &minute,
        ),
        (
            "DELETE FROM latency_minute WHERE ts < now() - $1::text::interval",
            &minute,
        ),
        (
            "DELETE FROM client_hourly WHERE hour < now() - $1::text::interval",
            &detail,
        ),
        (
            "DELETE FROM host_hourly WHERE hour < now() - $1::text::interval",
            &detail,
        ),
        (
            "DELETE FROM object_daily WHERE day < (now() - $1::text::interval)::date",
            &detail,
        ),
        (
            "DELETE FROM app_log WHERE ts < now() - $1::text::interval",
            &logs,
        ),
    ] {
        c.execute(sql, &[iv]).await.map_err(me)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: Kind, client: &str, bytes: u64, ttfb: u32) -> ReqEvent {
        ReqEvent {
            ts: st(1_800_000_030),
            client: client.parse().unwrap(),
            method: "GET".into(),
            host: "dl.delivery.mp.microsoft.com".into(),
            path: "/a".into(),
            range: None,
            status: 206,
            kind,
            bytes,
            ttfb_ms: ttfb,
            ms: ttfb,
            object: Some(("k1".into(), 5000)),
        }
    }

    #[test]
    fn latency_buckets() {
        assert_eq!(lat_bucket(0), 0);
        assert_eq!(lat_bucket(1), 0);
        assert_eq!(lat_bucket(2), 1);
        assert_eq!(lat_bucket(3), 2);
        assert_eq!(lat_bucket(10_000), LAT_EDGES_MS.len() - 1);
        assert_eq!(lat_bucket(10_001), LAT_EDGES_MS.len());
        assert_eq!(LAT_BUCKETS, 14);
    }

    #[test]
    fn aggregation_and_merge() {
        let mut a = Agg::default();
        a.add_request(ev(Kind::Hit, "10.0.0.1", 100, 3), "nonhits");
        a.add_request(ev(Kind::Miss, "10.0.0.1", 50, 400), "nonhits");
        a.add_request(ev(Kind::Hit, "10.0.0.2", 10, 1), "nonhits");
        a.add_upstream("dl.delivery.mp.microsoft.com", 77, st(1_800_000_030));
        let m = a.minutes.values().next().unwrap();
        assert_eq!((m.requests, m.hits, m.misses), (3, 2, 1));
        assert_eq!((m.bytes_served, m.bytes_hit, m.bytes_up), (160, 110, 77));
        assert_eq!(m.lat.iter().sum::<i32>(), 3);
        assert_eq!(a.clients.len(), 2);
        assert_eq!(a.rows.len(), 1, "Modus nonhits protokolliert nur den Miss");
        assert_eq!(a.objects.values().next().unwrap().requests, 3);

        let mut b = Agg::default();
        b.add_request(ev(Kind::Hit, "10.0.0.1", 1, 1), "all");
        b.merge(a);
        let m = b.minutes.values().next().unwrap();
        assert_eq!(m.requests, 4);
        assert_eq!(b.clients.len(), 2);
        assert_eq!(b.rows.len(), 2);
    }

    #[test]
    fn log_modes() {
        for (mode, kind, status, kept) in [
            ("off", Kind::Miss, 206, false),
            ("errors", Kind::Miss, 206, false),
            ("errors", Kind::Error, 502, true),
            ("errors", Kind::Hit, 404, true),
            ("nonhits", Kind::Hit, 200, false),
            ("nonhits", Kind::Bypass, 200, true),
            ("all", Kind::Hit, 200, true),
        ] {
            let mut a = Agg::default();
            let mut e = ev(kind, "10.0.0.1", 1, 1);
            e.status = status;
            a.add_request(e, mode);
            assert_eq!(a.rows.len() == 1, kept, "{mode} {kind:?} {status}");
        }
    }

    #[test]
    fn backlog_is_trimmed() {
        let mut a = Agg::default();
        a.add_request(ev(Kind::Hit, "10.0.0.1", 1, 1), "all");
        a.trim_backlog(1_800_000_030 + MAX_BACKLOG_MINUTES * 60 + 2 * 86_400);
        assert!(a.is_empty());
    }
}

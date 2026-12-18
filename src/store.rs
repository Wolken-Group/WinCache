use crate::util::now_secs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::fs;

/// Metadaten bleiben so lange im Speicher, bevor sie neu von der Platte gelesen werden
const META_TTL: Duration = Duration::from_secs(60);
const META_SHARDS: usize = 64;
const META_SHARD_CAP: usize = 2048;
/// Zugriffszeit (mtime der meta.json) höchstens so oft auffrischen
const TOUCH_EVERY_SECS: u64 = 300;
/// So lange gilt ein Slice nach erfolgreicher Prüfung als geprüft (danach wird er beim nächsten Lesen erneut geprüft)
const VERIFY_TTL: Duration = Duration::from_secs(6 * 3600);
const VERIFY_SHARD_CAP: usize = 16_384;

/// Merkt sich, welche Slices kürzlich geprüft wurden, damit Treffer nicht bei jedem Zugriff erneut gehasht werden.
struct Verified {
    shards: Vec<Mutex<HashMap<String, Instant>>>,
}

impl Verified {
    fn new() -> Self {
        Self {
            shards: (0..META_SHARDS)
                .map(|_| Mutex::new(HashMap::new()))
                .collect(),
        }
    }

    fn shard(&self, key: &str) -> &Mutex<HashMap<String, Instant>> {
        let i = key
            .get(..2)
            .and_then(|h| usize::from_str_radix(h, 16).ok())
            .unwrap_or(0);
        &self.shards[i % META_SHARDS]
    }
}

struct Entry {
    meta: Arc<Meta>,
    loaded: Instant,
    touched: u64,
}

/// Zwischenspeicher für Objekt-Metadaten: spart bei Tausenden Clients das Lesen und Auswerten der meta.json je Anfrage.
struct MetaCache {
    shards: Vec<Mutex<HashMap<String, Entry>>>,
}

impl MetaCache {
    fn new() -> Self {
        Self {
            shards: (0..META_SHARDS)
                .map(|_| Mutex::new(HashMap::new()))
                .collect(),
        }
    }

    fn shard(&self, key: &str) -> &Mutex<HashMap<String, Entry>> {
        let i = key
            .get(..2)
            .and_then(|h| usize::from_str_radix(h, 16).ok())
            .unwrap_or(0);
        &self.shards[i % META_SHARDS]
    }

    fn put(&self, key: &str, meta: Arc<Meta>, touched: u64) {
        let mut sh = self.shard(key).lock().unwrap();
        if sh.len() >= META_SHARD_CAP && !sh.contains_key(key) {
            sh.retain(|_, e| e.loaded.elapsed() < META_TTL);
            if sh.len() >= META_SHARD_CAP {
                sh.clear();
            }
        }
        sh.insert(
            key.to_string(),
            Entry {
                meta,
                loaded: Instant::now(),
                touched,
            },
        );
    }

    fn remove(&self, key: &str) {
        self.shard(key).lock().unwrap().remove(key);
    }

    fn clear(&self) {
        for s in &self.shards {
            s.lock().unwrap().clear();
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Meta {
    pub host: String,
    pub path: String,
    pub total: u64,
    pub slice: u64,
    /// Generation: Slices liegen in einem eigenen Unterordner, damit ein neu
    /// geladenes Objekt nie mit Slices einer älteren Version vermischt wird.
    pub gen: String,
    pub fetched_at: u64,
    pub content_type: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

impl Meta {
    pub fn slice_range(&self, n: u64) -> (u64, u64) {
        let s = n * self.slice;
        (s, (s + self.slice).min(self.total) - 1)
    }

    pub fn slice_count(&self) -> u64 {
        self.total.div_ceil(self.slice)
    }
}

#[derive(Serialize, Clone)]
pub struct ObjInfo {
    pub key: String,
    #[serde(skip)]
    pub dir: PathBuf,
    #[serde(skip)]
    pub gen: Option<String>,
    pub host: String,
    pub path: String,
    pub total: u64,
    pub disk_bytes: u64,
    pub slices_cached: u64,
    pub slices_total: u64,
    pub last_access: u64,
    pub fetched_at: u64,
    #[serde(skip)]
    pub newest: u64,
}

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
    cache: Arc<MetaCache>,
    verified: Arc<Verified>,
}

fn secs(t: io::Result<SystemTime>) -> u64 {
    t.ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs())
}

fn walk(dir: &Path, f: &mut dyn FnMut(&Path, &std::fs::Metadata)) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let Ok(md) = e.metadata() else { continue };
        if md.is_dir() {
            walk(&p, f);
        } else {
            f(&p, &md);
        }
    }
}

impl Store {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            cache: Arc::new(MetaCache::new()),
            verified: Arc::new(Verified::new()),
        }
    }

    fn verify_id(key: &str, gen: &str, n: u64) -> String {
        format!("{key}/{gen}/{n}")
    }

    /// Wurde der Slice vor kurzem erfolgreich geprüft (oder gerade frisch geschrieben)?
    pub fn recently_verified(&self, key: &str, gen: &str, n: u64) -> bool {
        let sh = self.verified.shard(key).lock().unwrap();
        sh.get(&Self::verify_id(key, gen, n))
            .is_some_and(|t| t.elapsed() < VERIFY_TTL)
    }

    pub fn mark_verified(&self, key: &str, gen: &str, n: u64) {
        let mut sh = self.verified.shard(key).lock().unwrap();
        if sh.len() >= VERIFY_SHARD_CAP {
            sh.retain(|_, t| t.elapsed() < VERIFY_TTL);
            if sh.len() >= VERIFY_SHARD_CAP {
                sh.clear();
            }
        }
        sh.insert(Self::verify_id(key, gen, n), Instant::now());
    }

    pub fn unmark_verified(&self, key: &str, gen: &str, n: u64) {
        self.verified
            .shard(key)
            .lock()
            .unwrap()
            .remove(&Self::verify_id(key, gen, n));
    }

    pub fn objects_dir(&self) -> PathBuf {
        self.root.join("objects")
    }

    pub fn key(host: &str, path: &str) -> String {
        let mut h = Sha256::new();
        h.update(host.as_bytes());
        h.update([0u8]);
        h.update(path.as_bytes());
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn valid_key(key: &str) -> bool {
        key.len() == 64 && key.bytes().all(|b| b.is_ascii_hexdigit())
    }

    pub fn obj_dir(&self, key: &str) -> PathBuf {
        self.objects_dir().join(&key[..2]).join(key)
    }

    pub fn slice_path(&self, key: &str, gen: &str, n: u64) -> PathBuf {
        self.obj_dir(key).join(gen).join(format!("s{n}"))
    }

    /// Datei mit der SHA-256-Summe (hex) eines Slices, liegt neben der Slice-Datei
    pub fn sum_path(&self, key: &str, gen: &str, n: u64) -> PathBuf {
        self.obj_dir(key).join(gen).join(format!("s{n}.sum"))
    }

    pub async fn slice_exists(&self, key: &str, gen: &str, n: u64) -> bool {
        fs::try_exists(self.slice_path(key, gen, n))
            .await
            .unwrap_or(false)
    }

    /// Metadaten des Objekts (aus dem Speicher, höchstens eine Minute alt, sonst von der Platte).
    pub async fn load_meta(&self, key: &str) -> Option<Arc<Meta>> {
        let prev_touched = {
            let sh = self.cache.shard(key).lock().unwrap();
            match sh.get(key) {
                Some(e) if e.loaded.elapsed() < META_TTL => return Some(e.meta.clone()),
                Some(e) => e.touched,
                None => 0,
            }
        };
        let bytes = fs::read(self.obj_dir(key).join("meta.json")).await.ok()?;
        let meta: Arc<Meta> = Arc::new(serde_json::from_slice(&bytes).ok()?);
        self.cache.put(key, meta.clone(), prev_touched);
        Some(meta)
    }

    pub async fn save_meta(&self, key: &str, meta: &Meta) -> io::Result<()> {
        let dir = self.obj_dir(key);
        fs::create_dir_all(&dir).await?;
        let tmp = dir.join("meta.json.tmp");
        fs::write(&tmp, serde_json::to_vec(meta).map_err(io::Error::other)?).await?;
        fs::rename(&tmp, dir.join("meta.json")).await?;
        self.cache.put(key, Arc::new(meta.clone()), now_secs());
        Ok(())
    }

    /// Entfernt nur die Metadaten; die Slices räumt der Sweeper später weg.
    pub async fn invalidate(&self, key: &str) {
        self.cache.remove(key);
        let _ = fs::remove_file(self.obj_dir(key).join("meta.json")).await;
    }

    /// Objekt aus dem Speicher-Zwischenspeicher nehmen (nach dem Löschen auf der Platte)
    pub fn forget(&self, key: &str) {
        self.cache.remove(key);
    }

    /// Aktualisiert den Zugriffszeitpunkt (mtime von meta.json), höchstens alle 5 Minuten je Objekt.
    pub async fn touch(&self, key: &str) {
        let due = {
            let mut sh = self.cache.shard(key).lock().unwrap();
            match sh.get_mut(key) {
                Some(e) if now_secs().saturating_sub(e.touched) >= TOUCH_EVERY_SECS => {
                    e.touched = now_secs();
                    true
                }
                _ => false,
            }
        };
        if !due {
            return;
        }
        let p = self.obj_dir(key).join("meta.json");
        let _ = tokio::task::spawn_blocking(move || {
            let f = std::fs::OpenOptions::new().write(true).open(&p).ok()?;
            f.set_modified(SystemTime::now()).ok()?;
            Some(())
        })
        .await;
    }

    /// Liegen alle Slices `first..=last` auf der Platte? (ein Aufruf für alle, statt eines je Slice)
    pub async fn slices_present(&self, key: &str, gen: &str, first: u64, last: u64) -> bool {
        let dir = self.obj_dir(key).join(gen);
        tokio::task::spawn_blocking(move || {
            (first..=last).all(|n| std::fs::metadata(dir.join(format!("s{n}"))).is_ok())
        })
        .await
        .unwrap_or(false)
    }

    // ---- blockierende Verwaltungsfunktionen (in spawn_blocking aufrufen) ----

    pub fn scan(&self) -> Vec<ObjInfo> {
        let mut out = Vec::new();
        let Ok(shards) = std::fs::read_dir(self.objects_dir()) else {
            return out;
        };
        for shard in shards.flatten() {
            let Ok(objs) = std::fs::read_dir(shard.path()) else {
                continue;
            };
            for o in objs.flatten() {
                let dir = o.path();
                let key = o.file_name().to_string_lossy().into_owned();
                let meta_path = dir.join("meta.json");
                let meta: Option<Meta> = std::fs::read(&meta_path)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok());
                let last_access = secs(std::fs::metadata(&meta_path).and_then(|m| m.modified()));

                let (mut disk, mut newest) = (0u64, 0u64);
                walk(&dir, &mut |_, md| {
                    disk += md.len();
                    newest = newest.max(secs(md.modified()));
                });

                let mut slices_cached = 0;
                if let Some(m) = &meta {
                    if let Ok(rd) = std::fs::read_dir(dir.join(&m.gen)) {
                        slices_cached = rd
                            .flatten()
                            .filter(|e| {
                                let n = e.file_name();
                                let n = n.to_string_lossy();
                                n.starts_with('s') && !n.ends_with(".part") && !n.ends_with(".sum")
                            })
                            .count() as u64;
                    }
                }

                out.push(ObjInfo {
                    key,
                    dir,
                    gen: meta.as_ref().map(|m| m.gen.clone()),
                    host: meta.as_ref().map(|m| m.host.clone()).unwrap_or_default(),
                    path: meta.as_ref().map(|m| m.path.clone()).unwrap_or_default(),
                    total: meta.as_ref().map_or(0, |m| m.total),
                    disk_bytes: disk,
                    slices_cached,
                    slices_total: meta.as_ref().map_or(0, Meta::slice_count),
                    last_access,
                    fetched_at: meta.as_ref().map_or(0, |m| m.fetched_at),
                    newest,
                });
            }
        }
        out
    }

    /// Entfernt veraltete Generationen und liegengebliebene .part-Dateien (älter als 1 h)
    /// bzw. ganze Verzeichnisse ohne Metadaten. Liefert die Zahl der freigegebenen Bytes.
    pub fn clean_object(&self, o: &ObjInfo) -> u64 {
        let now = now_secs();
        let old = |t: u64| now.saturating_sub(t) > 3600;
        let mut freed = 0u64;
        let Some(gen) = &o.gen else {
            if old(o.newest) && std::fs::remove_dir_all(&o.dir).is_ok() {
                freed = o.disk_bytes;
            }
            return freed;
        };
        let Ok(rd) = std::fs::read_dir(&o.dir) else {
            return 0;
        };
        for e in rd.flatten() {
            let Ok(md) = e.metadata() else { continue };
            if !md.is_dir() {
                continue;
            }
            if e.file_name().to_string_lossy() != gen.as_str() {
                let mut newest = secs(md.modified());
                let mut bytes = 0u64;
                walk(&e.path(), &mut |_, m| {
                    newest = newest.max(secs(m.modified()));
                    bytes += m.len();
                });
                if old(newest) && std::fs::remove_dir_all(e.path()).is_ok() {
                    freed += bytes;
                }
            } else {
                walk(&e.path(), &mut |p, m| {
                    if p.extension().is_some_and(|x| x == "part")
                        && old(secs(m.modified()))
                        && std::fs::remove_file(p).is_ok()
                    {
                        freed += m.len();
                    }
                });
            }
        }
        freed
    }

    pub fn remove_object(&self, key: &str) -> io::Result<()> {
        if !Self::valid_key(key) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ungültiger Schlüssel",
            ));
        }
        self.cache.remove(key);
        std::fs::remove_dir_all(self.obj_dir(key))
    }

    pub fn clear(&self) -> io::Result<()> {
        self.cache.clear();
        match std::fs::remove_dir_all(self.objects_dir()) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        std::fs::create_dir_all(self.objects_dir())
    }
}

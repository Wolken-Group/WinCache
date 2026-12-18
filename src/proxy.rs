use crate::{
    auth::Auth,
    config::{Boot, VERSION},
    db::Db,
    metrics::{GuardedBody, Kind, Metrics, Recorder},
    settings::{Hub, Snapshot},
    store::{Meta, ObjInfo, Store},
    tls::TlsState,
    update::Updater,
    util::{now_millis, now_secs},
};
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use futures_util::{Stream, StreamExt, TryStreamExt};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, StreamBody};
use hyper::{
    body::{Frame, Incoming},
    header, HeaderMap, Method, Request, Response,
};
use md5::Md5;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    convert::Infallible,
    io::{self, SeekFrom},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufWriter},
    sync::{Mutex as AsyncMutex, Semaphore},
};
use tokio_util::{io::ReaderStream, sync::CancellationToken};

pub type Body = UnsyncBoxBody<Bytes, io::Error>;

pub fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

pub fn empty() -> Body {
    full(Bytes::new())
}

fn stream_body<S>(s: S) -> Body
where
    S: Stream<Item = io::Result<Bytes>> + Send + 'static,
{
    StreamBody::new(s.map_ok(Frame::data)).boxed_unsync()
}

pub fn text(code: u16, msg: &'static str, cache: Option<&'static str>) -> Response<Body> {
    let mut b = Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8");
    if let Some(c) = cache {
        b = b.header("x-cache", c);
    }
    b.body(full(msg)).unwrap()
}

// ---------------------------------------------------------------------------
// Single-Flight: pro Slice / Objekt wird nur einmal gleichzeitig geladen
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Inflight(Mutex<HashMap<String, Arc<AsyncMutex<()>>>>);

/// Hält den Eintrag in der Single-Flight-Tabelle. Beim Freigeben (auch wenn die Anfrage abgebrochen wird, etwa weil
/// der Client die Verbindung trennt) wird der Eintrag entfernt, sobald niemand mehr wartet.
struct FlightGuard<'a> {
    map: &'a Inflight,
    key: String,
    lock: Arc<AsyncMutex<()>>,
}

impl Inflight {
    fn get<'a>(&'a self, k: &str) -> FlightGuard<'a> {
        let lock = self
            .0
            .lock()
            .unwrap()
            .entry(k.to_string())
            .or_default()
            .clone();
        FlightGuard {
            map: self,
            key: k.to_string(),
            lock,
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        let mut m = self.map.0.lock().unwrap();
        // Map + diese Referenz = 2; mehr bedeutet, dass noch jemand wartet.
        if Arc::strong_count(&self.lock) <= 2 {
            m.remove(&self.key);
        }
    }
}

struct Active<'a>(&'a AtomicU64);

impl<'a> Active<'a> {
    fn new(c: &'a AtomicU64) -> Self {
        c.fetch_add(1, Relaxed);
        Self(c)
    }
}

impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

// ---------------------------------------------------------------------------
// App
// ---------------------------------------------------------------------------

pub struct App {
    pub boot: Boot,
    pub hub: Arc<Hub>,
    pub db: Db,
    pub store: Store,
    pub metrics: Arc<Metrics>,
    pub updater: Arc<Updater>,
    pub auth: Arc<Auth>,
    pub tls: Arc<TlsState>,
    pub shutdown: CancellationToken,
    pub restart_requested: AtomicBool,
    pub listeners: crate::server::Status,
    pub db_description: String,
    pub db_version: String,
    /// Cache-Verzeichnis, mit dem der Prozess gestartet wurde (Änderung der Einstellung wirkt erst nach einem Neustart)
    pub cache_dir: PathBuf,
    pub started_cache_dir_setting: String,
    pub conn_sem: Arc<Semaphore>,
    conn_limit: AtomicU32,
    client: reqwest::Client,
    inflight: Inflight,
    upstream_sem: Arc<Semaphore>,
    upstream_limit: AtomicU32,
    objects: Mutex<Option<(Instant, Arc<Vec<ObjInfo>>)>>,
}

fn resize(sem: &Semaphore, cur: &AtomicU32, new: u32) {
    let old = cur.swap(new, Relaxed);
    if new > old {
        sem.add_permits((new - old) as usize);
    } else if new < old {
        sem.forget_permits((old - new) as usize);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// MD5, die der Ursprung für genau diese Antwort mitliefert (`Content-MD5` einer vollständigen 200-Antwort, bzw.
/// `x-ms-blob-content-md5`, wenn der Slice das ganze Objekt ist). Bei Teilantworten wäre der Wert nicht eindeutig zuzuordnen.
fn upstream_md5(h: &HeaderMap, status: u16, expect: u64, n: u64, total: u64) -> Option<Vec<u8>> {
    use base64::Engine;
    let whole = n == 0 && expect == total;
    let v = if status == 200 {
        h.get("content-md5")
    } else if whole {
        h.get("x-ms-blob-content-md5")
            .or_else(|| h.get("content-md5"))
    } else {
        None
    }?;
    let b = base64::engine::general_purpose::STANDARD
        .decode(v.to_str().ok()?.trim())
        .ok()?;
    (b.len() == 16).then_some(b)
}

/// Prüft eine Slice-Datei gegen die gespeicherte SHA-256-Summe. Fehlt die Summe (Slice aus einer älteren Version),
/// wird sie jetzt nachgetragen. `false` heißt: Inhalt weicht ab.
async fn verify_slice(store: &Store, key: &str, gen: &str, n: u64) -> io::Result<bool> {
    let path = store.slice_path(key, gen, n);
    let sum_path = store.sum_path(key, gen, n);
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut f = std::fs::File::open(&path)?;
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let r = f.read(&mut buf)?;
            if r == 0 {
                break;
            }
            h.update(&buf[..r]);
        }
        let got = hex(&h.finalize());
        match std::fs::read_to_string(&sum_path) {
            Ok(want) => Ok(want.trim() == got),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::write(&sum_path, &got)?;
                Ok(true)
            }
            Err(e) => Err(e),
        }
    })
    .await
    .map_err(io::Error::other)?
}

/// Fehler beim Schreiben/Lesen des Cache-Verzeichnisses (z. B. Platte voll) im Gegensatz zu Fehlern der Verbindung zum
/// Ursprung (auch diese enthalten einen `io::Error` in der Fehlerkette).
fn is_disk_error(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<io::Error>()) && !e.chain().any(|c| c.is::<reqwest::Error>())
}

fn parse_content_range(h: &HeaderMap) -> Option<(u64, u64, u64)> {
    let v = h.get(header::CONTENT_RANGE)?.to_str().ok()?.trim();
    let v = v.strip_prefix("bytes ")?;
    let (r, t) = v.split_once('/')?;
    let (s, e) = r.split_once('-')?;
    Some((
        s.trim().parse().ok()?,
        e.trim().parse().ok()?,
        t.trim().parse().ok()?,
    ))
}

fn header_string(h: &HeaderMap, name: header::HeaderName) -> Option<String> {
    h.get(name)?.to_str().ok().map(str::to_owned)
}

impl App {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        boot: Boot,
        hub: Arc<Hub>,
        db: Db,
        metrics: Arc<Metrics>,
        shutdown: CancellationToken,
        db_description: String,
        db_version: String,
    ) -> Result<Arc<Self>> {
        let snap = hub.get();
        // Weiterleitungen des Ursprungs nur zu Hosts, die auch für Clients erlaubt sind (sonst könnte ein
        // manipulierter Ursprung den Server auf interne Adressen umlenken), höchstens 5 Stück.
        let redirect_hub = hub.clone();
        let redirect = reqwest::redirect::Policy::custom(move |attempt| {
            let allowed = attempt
                .url()
                .host_str()
                .is_some_and(|h| redirect_hub.get().is_allowed(&h.to_ascii_lowercase()));
            if attempt.previous().len() >= 5 {
                attempt.error("zu viele Weiterleitungen")
            } else if allowed {
                attempt.follow()
            } else {
                attempt.stop()
            }
        });
        let client = reqwest::Client::builder()
            .redirect(redirect)
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(64)
            .pool_idle_timeout(Duration::from_secs(90))
            .tcp_keepalive(Duration::from_secs(60))
            .tcp_nodelay(true)
            .build()
            .context("HTTP-Client konnte nicht erstellt werden")?;
        let cache_dir = if snap.s.cache_dir.is_empty() {
            boot.data_dir.join("cache")
        } else {
            PathBuf::from(&snap.s.cache_dir)
        };
        std::fs::create_dir_all(cache_dir.join("objects")).with_context(|| {
            format!(
                "Cache-Verzeichnis {} nicht beschreibbar",
                cache_dir.display()
            )
        })?;
        let updater = Arc::new(Updater::new(hub.clone(), boot.data_dir.clone())?);
        Ok(Arc::new(Self {
            store: Store::new(cache_dir.clone()),
            cache_dir,
            started_cache_dir_setting: snap.s.cache_dir.clone(),
            conn_sem: Arc::new(Semaphore::new(snap.s.max_connections as usize)),
            conn_limit: AtomicU32::new(snap.s.max_connections),
            upstream_sem: Arc::new(Semaphore::new(snap.s.upstream_concurrency as usize)),
            upstream_limit: AtomicU32::new(snap.s.upstream_concurrency),
            boot,
            hub,
            db,
            metrics,
            updater,
            auth: Auth::new(),
            tls: TlsState::new(),
            shutdown,
            restart_requested: AtomicBool::new(false),
            listeners: Default::default(),
            db_description,
            db_version,
            client,
            inflight: Inflight::default(),
            objects: Mutex::new(None),
        }))
    }

    /// Grenzen für gleichzeitige Verbindungen und Upstream-Anfragen an geänderte Einstellungen anpassen.
    pub fn apply_limits(&self, s: &Snapshot) {
        resize(&self.conn_sem, &self.conn_limit, s.s.max_connections);
        resize(
            &self.upstream_sem,
            &self.upstream_limit,
            s.s.upstream_concurrency,
        );
    }

    /// Cache-Nutzung neu ermitteln (blockierend, in spawn_blocking aufrufen).
    pub fn refresh_usage(&self) {
        self.set_usage(self.store.scan());
    }

    /// Cache-Nutzung aus einem bereits ermittelten Bestand übernehmen.
    pub fn set_usage(&self, objs: Vec<ObjInfo>) {
        self.metrics
            .cache_bytes
            .store(objs.iter().map(|o| o.disk_bytes).sum(), Relaxed);
        self.metrics.cache_objects.store(
            objs.iter().filter(|o| o.gen.is_some()).count() as u64,
            Relaxed,
        );
        *self.objects.lock().unwrap() = Some((Instant::now(), Arc::new(objs)));
    }

    /// Inhalt des Caches (Abtasten der Platte); höchstens `max_age` alt.
    pub async fn objects(self: &Arc<Self>, max_age: Duration) -> Arc<Vec<ObjInfo>> {
        if let Some((t, v)) = &*self.objects.lock().unwrap() {
            if t.elapsed() < max_age {
                return v.clone();
            }
        }
        let a = self.clone();
        let _ = tokio::task::spawn_blocking(move || a.refresh_usage()).await;
        self.objects
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    }

    fn is_expired(&self, snap: &Snapshot, m: &Meta) -> bool {
        now_secs().saturating_sub(m.fetched_at) > snap.s.max_age_days * 86_400
    }

    fn upstream_request(
        &self,
        snap: &Snapshot,
        method: reqwest::Method,
        host: &str,
        pq: &str,
        ua: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let url = match &self.boot.upstream_base {
            Some(b) => format!("{}{}", b.trim_end_matches('/'), pq),
            None => format!("{}://{}{}", snap.s.upstream_scheme, host, pq),
        };
        let mut rb = self
            .client
            .request(method, url)
            .header(
                reqwest::header::USER_AGENT,
                ua.unwrap_or(&format!("wincache/{VERSION}")),
            )
            .header(reqwest::header::ACCEPT_ENCODING, "identity");
        if self.boot.upstream_base.is_some() {
            rb = rb.header(reqwest::header::HOST, host);
        }
        rb
    }

    async fn upstream_get(
        &self,
        snap: &Snapshot,
        host: &str,
        pq: &str,
        range: Option<String>,
        ua: Option<&str>,
        if_range: Option<&str>,
    ) -> Result<reqwest::Response> {
        let mut rb = self.upstream_request(snap, reqwest::Method::GET, host, pq, ua);
        if let Some(r) = range {
            rb = rb.header(reqwest::header::RANGE, r);
        }
        if let Some(v) = if_range {
            rb = rb.header(reqwest::header::IF_RANGE, v);
        }
        rb.send().await.context("Upstream-Anfrage fehlgeschlagen")
    }

    #[allow(clippy::too_many_arguments)]
    /// Antwort des Ursprungsservers in eine Slice-Datei schreiben (atomar per Umbenennen).
    async fn write_slice(
        &self,
        host: &str,
        key: &str,
        gen: &str,
        n: u64,
        total: u64,
        resp: reqwest::Response,
        expect: u64,
    ) -> Result<()> {
        let expect_md5 = upstream_md5(resp.headers(), resp.status().as_u16(), expect, n, total);
        let path = self.store.slice_path(key, gen, n);
        fs::create_dir_all(path.parent().unwrap()).await?;
        let part = path.with_extension("part");
        let mut w = BufWriter::with_capacity(1 << 20, fs::File::create(&part).await?);
        let mut got = 0u64;
        let mut sha = Sha256::new();
        let mut md5 = expect_md5.as_ref().map(|_| Md5::new());
        let mut stream = resp.bytes_stream();
        let result: Result<()> = async {
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.context("Upstream-Lesefehler")?;
                got += chunk.len() as u64;
                if got > expect {
                    bail!("Upstream lieferte mehr Daten als angefordert");
                }
                sha.update(&chunk);
                if let Some(m) = md5.as_mut() {
                    m.update(&chunk);
                }
                w.write_all(&chunk).await?;
            }
            w.flush().await?;
            if got != expect {
                bail!("Slice unvollständig: {got} von {expect} Bytes");
            }
            if let (Some(m), Some(want)) = (md5.take(), expect_md5.as_ref()) {
                if m.finalize().as_slice() != want.as_slice() {
                    bail!(
                        "Prüfsumme (MD5) der Upstream-Antwort stimmt nicht mit dem Header überein"
                    );
                }
            }
            Ok(())
        }
        .await;
        drop(w);
        if let Err(e) = result {
            let _ = fs::remove_file(&part).await;
            // Bereits übertragene Bytes zählen trotzdem als Upstream-Verkehr
            self.metrics.upstream(host, got);
            return Err(e);
        }
        // Summe zuerst, dann die Slice-Datei: ein Slice ohne Summe wird beim ersten Lesen nachgetragen
        let sum_path = self.store.sum_path(key, gen, n);
        fs::write(&sum_path, hex(&sha.finalize())).await?;
        fs::rename(&part, &path).await?;
        self.store.mark_verified(key, gen, n);
        self.metrics.upstream(host, got);
        self.metrics.cache_bytes.fetch_add(got, Relaxed);
        Ok(())
    }

    /// Erste Anfrage für ein Objekt: Slice 0 laden, Gesamtgröße ermitteln, Metadaten speichern.
    /// `Ok(None)` heißt: nicht cachebar (z. B. Server ignoriert Range) -> durchreichen.
    async fn probe(
        &self,
        snap: &Snapshot,
        key: &str,
        host: &str,
        path: &str,
        pq: &str,
        ua: Option<&str>,
    ) -> Result<Option<Arc<Meta>>> {
        let _permit = self.upstream_sem.acquire().await?;
        let _active = Active::new(&self.metrics.active_fetches);
        let slice = snap.s.slice_bytes();
        let resp = self
            .upstream_get(
                snap,
                host,
                pq,
                Some(format!("bytes=0-{}", slice - 1)),
                ua,
                None,
            )
            .await?;
        let h = resp.headers().clone();
        let total = match resp.status().as_u16() {
            206 => match parse_content_range(&h) {
                Some((0, _, total)) => total,
                _ => return Ok(None),
            },
            200 => match resp.content_length() {
                Some(l) if l <= slice => l,
                _ => return Ok(None),
            },
            _ => return Ok(None),
        };
        if total == 0 {
            return Ok(None);
        }
        let meta = Meta {
            host: host.to_string(),
            path: path.to_string(),
            total,
            slice,
            gen: format!("{:x}", now_millis()),
            fetched_at: now_secs(),
            content_type: header_string(&h, header::CONTENT_TYPE),
            etag: header_string(&h, header::ETAG),
            last_modified: header_string(&h, header::LAST_MODIFIED),
        };
        let is_new = self.store.load_meta(key).await.is_none();
        self.write_slice(host, key, &meta.gen, 0, total, resp, total.min(slice))
            .await?;
        self.store.save_meta(key, &meta).await?;
        if is_new {
            // Näherungswert; der nächste Aufräumlauf ermittelt die exakte Zahl
            self.metrics.cache_objects.fetch_add(1, Relaxed);
        }
        Ok(Some(Arc::new(meta)))
    }

    async fn ensure_meta(
        &self,
        snap: &Snapshot,
        key: &str,
        host: &str,
        path: &str,
        pq: &str,
        ua: Option<&str>,
    ) -> Result<Option<Arc<Meta>>> {
        let lk = format!("{key}/meta");
        let flight = self.inflight.get(&lk);
        async {
            let _g = flight.lock.lock().await;
            if let Some(m) = self.store.load_meta(key).await {
                if !self.is_expired(snap, &m) {
                    return Ok(Some(m));
                }
            }
            let r = self.probe(snap, key, host, path, pq, ua).await;
            if matches!(r, Ok(None)) {
                self.store.invalidate(key).await;
            }
            r
        }
        .await
    }

    /// Bytes `a..=b` eines Objekts ohne Speichern vom Ursprung holen (Notbetrieb bei voller Platte).
    async fn direct_slice(
        &self,
        snap: &Snapshot,
        meta: &Meta,
        pq: &str,
        ua: Option<&str>,
        a: u64,
        b: u64,
    ) -> Result<(
        tokio::sync::OwnedSemaphorePermit,
        impl Stream<Item = reqwest::Result<Bytes>>,
    )> {
        let permit = self.upstream_sem.clone().acquire_owned().await?;
        let if_range = meta
            .etag
            .as_deref()
            .filter(|t| !t.starts_with("W/"))
            .or(meta.last_modified.as_deref());
        let resp = self
            .upstream_get(
                snap,
                &meta.host,
                pq,
                Some(format!("bytes={a}-{b}")),
                ua,
                if_range,
            )
            .await?;
        let ok = match resp.status().as_u16() {
            206 => matches!(parse_content_range(resp.headers()),
                Some((cs, _, tot)) if cs == a && tot == meta.total),
            200 => a == 0 && meta.total == b + 1 && resp.content_length() == Some(b + 1),
            _ => false,
        };
        if !ok {
            bail!("unerwartete Upstream-Antwort {}", resp.status());
        }
        self.metrics.upstream(&meta.host, b - a + 1);
        Ok((permit, resp.bytes_stream()))
    }

    async fn ensure_slice(
        &self,
        snap: &Snapshot,
        key: &str,
        meta: &Meta,
        pq: &str,
        ua: Option<&str>,
        n: u64,
    ) -> Result<()> {
        let lk = format!("{key}/{}/{n}", meta.gen);
        let flight = self.inflight.get(&lk);
        async {
            let _g = flight.lock.lock().await;
            if self.store.slice_exists(key, &meta.gen, n).await {
                return Ok(());
            }
            let _permit = self.upstream_sem.acquire().await?;
            let _active = Active::new(&self.metrics.active_fetches);
            let (s, e) = meta.slice_range(n);
            let expect = e - s + 1;
            let if_range = meta
                .etag
                .as_deref()
                .filter(|t| !t.starts_with("W/"))
                .or(meta.last_modified.as_deref());
            let resp = self
                .upstream_get(
                    snap,
                    &meta.host,
                    pq,
                    Some(format!("bytes={s}-{e}")),
                    ua,
                    if_range,
                )
                .await?;
            let st = resp.status().as_u16();
            let ok = match st {
                206 => matches!(parse_content_range(resp.headers()),
                    Some((cs, _, tot)) if cs == s && tot == meta.total),
                200 => s == 0 && meta.total == expect && resp.content_length() == Some(expect),
                _ => false,
            };
            if !ok {
                // Objekt hat sich upstream geändert -> Metadaten verwerfen, Neuladen erzwingen
                if matches!(st, 200 | 206 | 412) {
                    self.store.invalidate(key).await;
                }
                bail!("unerwartete Upstream-Antwort {st} für Slice {n}");
            }
            self.write_slice(&meta.host, key, &meta.gen, n, meta.total, resp, expect)
                .await
        }
        .await
    }
}

// ---------------------------------------------------------------------------
// Anfragebehandlung
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq)]
enum RangeSpec {
    Full,
    Partial(u64, u64),
    Unsatisfiable,
}

fn parse_range(h: Option<&str>, total: u64) -> RangeSpec {
    let Some(h) = h else { return RangeSpec::Full };
    let Some(spec) = h.trim().strip_prefix("bytes=") else {
        return RangeSpec::Full;
    };
    if spec.contains(',') || total == 0 {
        return RangeSpec::Full;
    }
    let Some((a, b)) = spec.split_once('-') else {
        return RangeSpec::Full;
    };
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() {
        let Ok(n) = b.parse::<u64>() else {
            return RangeSpec::Full;
        };
        if n == 0 {
            return RangeSpec::Unsatisfiable;
        }
        let n = n.min(total);
        return RangeSpec::Partial(total - n, total - 1);
    }
    let Ok(start) = a.parse::<u64>() else {
        return RangeSpec::Full;
    };
    if start >= total {
        return RangeSpec::Unsatisfiable;
    }
    let end = if b.is_empty() {
        total - 1
    } else {
        match b.parse::<u64>() {
            Ok(e) if e >= start => e.min(total - 1),
            _ => return RangeSpec::Full,
        }
    };
    RangeSpec::Partial(start, end)
}

/// Trennt `cacheHostOrigin` aus der Query; der Rest wird unverändert an den Ursprung weitergegeben.
fn split_query(q: Option<&str>) -> (Option<String>, String) {
    let mut origin = None;
    let mut rest = Vec::new();
    for part in q.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        match part.split_once('=') {
            Some((k, v)) if k.eq_ignore_ascii_case("cacheHostOrigin") => {
                origin = Some(v.to_ascii_lowercase());
            }
            _ => rest.push(part),
        }
    }
    (origin, rest.join("&"))
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('.')
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Was während der Bearbeitung einer Anfrage für die Auswertung anfällt
#[derive(Default)]
struct Ctx {
    host: String,
    object: Option<(String, u64)>,
    failed: Arc<AtomicBool>,
}

pub async fn handle(
    app: Arc<App>,
    peer: SocketAddr,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let start = Instant::now();
    let ts = SystemTime::now();
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let range = header_string(req.headers(), header::RANGE);
    let mut ctx = Ctx::default();

    let snap = app.hub.get();
    let resp = match serve(&app, &snap, req, &mut ctx).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("{} {path}: {e:#}", peer.ip());
            text(502, "Bad Gateway", Some("ERROR"))
        }
    };
    if path == "/healthz" {
        return Ok(resp);
    }

    let kind = resp
        .headers()
        .get("x-cache")
        .and_then(|v| v.to_str().ok())
        .map_or(Kind::Other, Kind::from_header);
    let (parts, body) = resp.into_parts();
    let rec = Recorder {
        metrics: app.metrics.clone(),
        start,
        ts,
        client: peer.ip(),
        method,
        host: ctx.host,
        path,
        range,
        status: parts.status.as_u16(),
        kind,
        object: ctx.object,
        failed: ctx.failed,
    };
    Ok(Response::from_parts(
        parts,
        GuardedBody::new(body, rec).boxed_unsync(),
    ))
}

async fn serve(
    app: &Arc<App>,
    snap: &Arc<Snapshot>,
    req: Request<Incoming>,
    ctx: &mut Ctx,
) -> Result<Response<Body>> {
    let head = req.method() == Method::HEAD;
    if req.method() != Method::GET && !head {
        return Ok(text(405, "Method Not Allowed", Some("DENIED")));
    }
    let path = req.uri().path().to_string();
    let (origin_q, rest_q) = split_query(req.uri().query());
    if path == "/healthz" && origin_q.is_none() {
        return Ok(text(200, "ok", None));
    }

    // Origin-Host: Delivery Optimization übergibt ihn als ?cacheHostOrigin=...,
    // ersatzweise wird der Host-Header genutzt.
    let host = origin_q.or_else(|| {
        header_string(req.headers(), header::HOST)
            .map(|h| h.split(':').next().unwrap_or("").to_ascii_lowercase())
    });
    let Some(host) = host.filter(|h| valid_host(h)) else {
        return Ok(text(
            400,
            "cacheHostOrigin fehlt oder ist ungültig",
            Some("DENIED"),
        ));
    };
    ctx.host = host.clone();
    if !snap.is_allowed(&host) {
        return Ok(text(403, "Host nicht erlaubt", Some("DENIED")));
    }

    let pq = if rest_q.is_empty() {
        path.clone()
    } else {
        format!("{path}?{rest_q}")
    };
    let range = header_string(req.headers(), header::RANGE);
    let ua = header_string(req.headers(), header::USER_AGENT);

    if snap.is_bypass(&host) {
        return passthrough(app, snap, &host, &pq, range.as_deref(), ua.as_deref(), head).await;
    }

    let key = Store::key(&host, &path);
    // `fresh`: Das Objekt wurde gerade erst vom Ursprung geholt (dabei landet schon der erste Abschnitt
    // auf der Platte) – das zählt nicht als Treffer.
    let (meta, fresh) = match app.store.load_meta(&key).await {
        Some(m) if !app.is_expired(snap, &m) => (m, false),
        _ => match app
            .ensure_meta(snap, &key, &host, &path, &pq, ua.as_deref())
            .await
        {
            Ok(Some(m)) => (m, true),
            Ok(None) => {
                return passthrough(app, snap, &host, &pq, range.as_deref(), ua.as_deref(), head)
                    .await
            }
            Err(e) if is_disk_error(&e) => {
                // Platte voll oder nicht beschreibbar: Clients direkt vom Ursprung bedienen, statt Fehler zu liefern
                tracing::warn!("Cache nicht beschreibbar, {host}{path} wird durchgereicht: {e:#}");
                return passthrough(app, snap, &host, &pq, range.as_deref(), ua.as_deref(), head)
                    .await;
            }
            Err(e) => return Err(e),
        },
    };
    app.store.touch(&key).await;
    ctx.object = Some((key.clone(), meta.total));

    let (status, start, end) = match parse_range(range.as_deref(), meta.total) {
        RangeSpec::Full => (200u16, 0, meta.total - 1),
        RangeSpec::Partial(s, e) => (206, s, e),
        RangeSpec::Unsatisfiable => {
            return Ok(Response::builder()
                .status(416)
                .header(header::CONTENT_RANGE, format!("bytes */{}", meta.total))
                .header(header::CONTENT_LENGTH, 0)
                .body(empty())?);
        }
    };

    // Treffer = die ersten (höchstens 32) benötigten Slices liegen schon auf der Platte
    // (ein einziger Aufruf für alle, statt eines je Slice).
    let first = start / meta.slice;
    let last = end / meta.slice;
    let hit = !fresh
        && app
            .store
            .slices_present(&key, &meta.gen, first, last.min(first + 31))
            .await;

    let mut b = Response::builder()
        .status(status)
        .header(
            header::CONTENT_TYPE,
            meta.content_type
                .as_deref()
                .unwrap_or("application/octet-stream"),
        )
        .header(header::CONTENT_LENGTH, end - start + 1)
        .header(header::ACCEPT_RANGES, "bytes")
        .header("x-cache", if hit { "HIT" } else { "MISS" });
    if status == 206 {
        b = b.header(
            header::CONTENT_RANGE,
            format!("bytes {start}-{end}/{}", meta.total),
        );
    }
    if let Some(e) = &meta.etag {
        b = b.header(header::ETAG, e.as_str());
    }
    if let Some(l) = &meta.last_modified {
        b = b.header(header::LAST_MODIFIED, l.as_str());
    }

    if head {
        return Ok(b.body(empty())?);
    }
    let stream = slice_stream(
        app.clone(),
        snap.clone(),
        key,
        meta,
        pq,
        ua,
        start,
        end,
        ctx.failed.clone(),
    );
    Ok(b.body(stream_body(stream))?)
}

#[allow(clippy::too_many_arguments)]
fn slice_stream(
    app: Arc<App>,
    snap: Arc<Snapshot>,
    key: String,
    meta: Arc<Meta>,
    pq: String,
    ua: Option<String>,
    start: u64,
    end: u64,
    failed: Arc<AtomicBool>,
) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
    async_stream::try_stream! {
        for n in (start / meta.slice)..=(end / meta.slice) {
            let path = app.store.slice_path(&key, &meta.gen, n);
            // Vor dem Ausliefern prüfen; ein beschädigter Slice wird verworfen und neu geladen (nur Slices auf der Platte)
            // Kürzlich geprüfte oder frisch geschriebene Slices werden nicht erneut gehasht (spart Lesezugriffe und CPU).
            if !app.store.recently_verified(&key, &meta.gen, n)
                && app.store.slice_exists(&key, &meta.gen, n).await
            {
                if verify_slice(&app.store, &key, &meta.gen, n).await.unwrap_or(false) {
                    app.store.mark_verified(&key, &meta.gen, n);
                } else {
                    tracing::warn!("Slice {n} von {}{} ist beschädigt und wird neu geladen", meta.host, meta.path);
                    app.store.unmark_verified(&key, &meta.gen, n);
                    let _ = fs::remove_file(&path).await;
                    let _ = fs::remove_file(app.store.sum_path(&key, &meta.gen, n)).await;
                }
            }
            // Direkt öffnen: bei Treffern spart das den Extra-Zugriff auf das Dateisystem je Slice
            let mut f = match fs::File::open(&path).await {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if let Err(e) = app.ensure_slice(&snap, &key, &meta, &pq, ua.as_deref(), n).await {
                        if !is_disk_error(&e) {
                            tracing::warn!("Slice {n} von {}{}: {e:#}", meta.host, meta.path);
                            failed.store(true, Relaxed);
                            Err(io::Error::other(e.to_string()))?;
                        }
                        // Platte voll oder nicht beschreibbar: den Abschnitt direkt vom Ursprung durchreichen
                        tracing::warn!("Slice {n} von {}{} nicht speicherbar, direkt geliefert: {e:#}", meta.host, meta.path);
                        let (s_start, s_end) = meta.slice_range(n);
                        let (a, b) = (start.max(s_start), end.min(s_end));
                        let (_permit, mut up) = app
                            .direct_slice(&snap, &meta, &pq, ua.as_deref(), a, b)
                            .await
                            .map_err(|e| {
                                failed.store(true, Relaxed);
                                io::Error::other(e.to_string())
                            })?;
                        let mut got = 0u64;
                        while let Some(chunk) = up.next().await {
                            let chunk = chunk.map_err(|e| {
                                failed.store(true, Relaxed);
                                io::Error::other(e)
                            })?;
                            got += chunk.len() as u64;
                            if got > b - a + 1 {
                                failed.store(true, Relaxed);
                                Err(io::Error::other("Upstream lieferte mehr Daten als angefordert"))?;
                            }
                            yield chunk;
                        }
                        if got != b - a + 1 {
                            failed.store(true, Relaxed);
                            Err(io::Error::other("Upstream-Antwort unvollständig"))?;
                        }
                        continue;
                    }
                    fs::File::open(&path).await.inspect_err(|_| failed.store(true, Relaxed))?
                }
                Err(e) => {
                    failed.store(true, Relaxed);
                    Err(e)?
                }
            };
            let (s_start, s_end) = meta.slice_range(n);
            let from = start.max(s_start) - s_start;
            let to = end.min(s_end) - s_start;
            f.seek(SeekFrom::Start(from)).await?;
            let mut rs = ReaderStream::with_capacity(f.take(to - from + 1), 512 * 1024);
            while let Some(chunk) = rs.next().await {
                yield chunk.inspect_err(|_| failed.store(true, Relaxed))?;
            }
        }
    }
}

/// Nicht cachebare Anfragen unverändert an den Ursprung weiterreichen.
async fn passthrough(
    app: &Arc<App>,
    snap: &Snapshot,
    host: &str,
    pq: &str,
    range: Option<&str>,
    ua: Option<&str>,
    head: bool,
) -> Result<Response<Body>> {
    let permit = app.upstream_sem.clone().acquire_owned().await?;
    let method = if head {
        reqwest::Method::HEAD
    } else {
        reqwest::Method::GET
    };
    let mut rb = app.upstream_request(snap, method, host, pq, ua);
    if let Some(r) = range {
        rb = rb.header(reqwest::header::RANGE, r);
    }
    let resp = rb.send().await.context("Upstream-Anfrage fehlgeschlagen")?;

    let mut b = Response::builder()
        .status(resp.status().as_u16())
        .header("x-cache", "BYPASS");
    for name in [
        header::CONTENT_TYPE,
        header::CONTENT_LENGTH,
        header::CONTENT_RANGE,
        header::ACCEPT_RANGES,
        header::ETAG,
        header::LAST_MODIFIED,
    ] {
        if let Some(v) = resp.headers().get(&name) {
            b = b.header(name, v);
        }
    }
    if head {
        return Ok(b.body(empty())?);
    }
    let stream = resp.bytes_stream().map(move |r| {
        let _held = &permit; // Upstream-Platz bleibt belegt, bis die Antwort fertig ist
        r.map_err(io::Error::other)
    });
    Ok(b.body(stream_body(stream))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range(None, 100), RangeSpec::Full);
        assert_eq!(
            parse_range(Some("bytes=0-9"), 100),
            RangeSpec::Partial(0, 9)
        );
        assert_eq!(
            parse_range(Some("bytes=90-"), 100),
            RangeSpec::Partial(90, 99)
        );
        assert_eq!(
            parse_range(Some("bytes=90-500"), 100),
            RangeSpec::Partial(90, 99)
        );
        assert_eq!(
            parse_range(Some("bytes=-10"), 100),
            RangeSpec::Partial(90, 99)
        );
        assert_eq!(
            parse_range(Some("bytes=-500"), 100),
            RangeSpec::Partial(0, 99)
        );
        assert_eq!(
            parse_range(Some("bytes=100-"), 100),
            RangeSpec::Unsatisfiable
        );
        assert_eq!(parse_range(Some("bytes=0-1,5-6"), 100), RangeSpec::Full);
        assert_eq!(parse_range(Some("bytes=9-3"), 100), RangeSpec::Full);
        assert_eq!(parse_range(Some("items=0-3"), 100), RangeSpec::Full);
    }

    #[test]
    fn query_splitting() {
        let (o, r) = split_query(Some(
            "P1=1&cacheHostOrigin=DL.Delivery.mp.microsoft.com&P2=x",
        ));
        assert_eq!(o.as_deref(), Some("dl.delivery.mp.microsoft.com"));
        assert_eq!(r, "P1=1&P2=x");
        let (o, r) = split_query(None);
        assert!(o.is_none() && r.is_empty());
    }

    #[test]
    fn md5_header_only_when_unambiguous() {
        use base64::Engine;
        let mut h = HeaderMap::new();
        let md5 = base64::engine::general_purpose::STANDARD.encode([7u8; 16]);
        h.insert("content-md5", md5.parse().unwrap());
        assert_eq!(upstream_md5(&h, 200, 10, 0, 10), Some(vec![7u8; 16]));
        // Teilantwort: Wert nicht eindeutig zuzuordnen
        assert_eq!(upstream_md5(&h, 206, 10, 1, 100), None);
        let mut h = HeaderMap::new();
        h.insert("x-ms-blob-content-md5", md5.parse().unwrap());
        assert_eq!(upstream_md5(&h, 206, 10, 0, 10), Some(vec![7u8; 16]));
        assert_eq!(upstream_md5(&h, 206, 10, 0, 100), None);
        h.insert("content-md5", "kaputt".parse().unwrap());
        assert_eq!(upstream_md5(&h, 200, 10, 0, 10), None);
    }

    #[tokio::test]
    async fn slice_verification_detects_corruption() {
        let dir = std::env::temp_dir().join(format!("wc-verify-{}", now_millis()));
        let store = Store::new(dir.clone());
        let key = Store::key("h", "/p");
        let sp = store.slice_path(&key, "g", 0);
        std::fs::create_dir_all(sp.parent().unwrap()).unwrap();
        std::fs::write(&sp, b"hello").unwrap();
        // ohne Summe: wird nachgetragen
        assert!(verify_slice(&store, &key, "g", 0).await.unwrap());
        assert!(store.sum_path(&key, "g", 0).exists());
        assert!(verify_slice(&store, &key, "g", 0).await.unwrap());
        std::fs::write(&sp, b"hellp").unwrap();
        assert!(!verify_slice(&store, &key, "g", 0).await.unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn inflight_entry_is_removed_when_request_is_cancelled() {
        let f = Arc::new(Inflight::default());
        // Abgebrochene Anfrage: Future wird mitten im Warten verworfen
        let g = f.get("k");
        let held = g.lock.clone().lock_owned().await;
        let f2 = f.clone();
        let waiter = tokio::spawn(async move {
            let g2 = f2.get("k");
            let _x = g2.lock.lock().await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        waiter.abort();
        let _ = waiter.await;
        drop(held);
        drop(g);
        assert_eq!(f.len(), 0);
    }

    #[test]
    fn hosts() {
        assert!(valid_host("dl.delivery.mp.microsoft.com"));
        assert!(!valid_host("evil.com/../x"));
        assert!(!valid_host("a b"));
        assert!(!valid_host(""));
    }
}

use crate::{
    config::{Config, VERSION},
    stats::{now_millis, now_secs, LogEntry, Stats},
    store::{Meta, Store},
    update::Updater,
};
use anyhow::{bail, Context, Result};
use bytes::Bytes;
use futures_util::{Stream, StreamExt, TryStreamExt};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, Full, StreamBody};
use hyper::{
    body::{Frame, Incoming},
    header, HeaderMap, Method, Request, Response,
};
use std::{
    collections::HashMap,
    convert::Infallible,
    io::{self, SeekFrom},
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufWriter},
    sync::Mutex as AsyncMutex,
};
use tokio_util::io::ReaderStream;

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

impl Inflight {
    fn get(&self, k: &str) -> Arc<AsyncMutex<()>> {
        self.0
            .lock()
            .unwrap()
            .entry(k.to_string())
            .or_default()
            .clone()
    }

    fn release(&self, k: &str, lock: Arc<AsyncMutex<()>>) {
        let mut m = self.0.lock().unwrap();
        // Map + lokale Referenz = 2; mehr bedeutet, dass noch jemand wartet.
        if Arc::strong_count(&lock) <= 2 {
            m.remove(k);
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
    pub cfg: Config,
    pub store: Store,
    pub stats: Stats,
    pub updater: Arc<Updater>,
    client: reqwest::Client,
    inflight: Inflight,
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
    pub fn new(cfg: Config) -> Result<Arc<Self>> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60))
            .build()
            .context("HTTP-Client konnte nicht erstellt werden")?;
        let updater = Arc::new(Updater::new(&cfg)?);
        Ok(Arc::new(Self {
            store: Store::new(cfg.cache_path()),
            cfg,
            stats: Stats::new(),
            updater,
            client,
            inflight: Inflight::default(),
        }))
    }

    /// Cache-Nutzung neu ermitteln (blockierend, in spawn_blocking aufrufen).
    pub fn refresh_usage(&self) {
        let objs = self.store.scan();
        self.stats
            .cache_bytes
            .store(objs.iter().map(|o| o.disk_bytes).sum(), Relaxed);
        self.stats.cache_objects.store(
            objs.iter().filter(|o| o.gen.is_some()).count() as u64,
            Relaxed,
        );
    }

    fn is_expired(&self, m: &Meta) -> bool {
        now_secs().saturating_sub(m.fetched_at) > self.cfg.max_age_days * 86_400
    }

    fn upstream_request(
        &self,
        method: reqwest::Method,
        host: &str,
        pq: &str,
        ua: Option<&str>,
    ) -> reqwest::RequestBuilder {
        let url = match &self.cfg.upstream_base {
            Some(b) => format!("{}{}", b.trim_end_matches('/'), pq),
            None => format!("{}://{}{}", self.cfg.upstream_scheme, host, pq),
        };
        let mut rb = self
            .client
            .request(method, url)
            .header(
                reqwest::header::USER_AGENT,
                ua.unwrap_or(&format!("wincache/{VERSION}")),
            )
            .header(reqwest::header::ACCEPT_ENCODING, "identity");
        if self.cfg.upstream_base.is_some() {
            rb = rb.header(reqwest::header::HOST, host);
        }
        rb
    }

    async fn upstream_get(
        &self,
        host: &str,
        pq: &str,
        range: Option<String>,
        ua: Option<&str>,
        if_range: Option<&str>,
    ) -> Result<reqwest::Response> {
        let mut rb = self.upstream_request(reqwest::Method::GET, host, pq, ua);
        if let Some(r) = range {
            rb = rb.header(reqwest::header::RANGE, r);
        }
        if let Some(v) = if_range {
            rb = rb.header(reqwest::header::IF_RANGE, v);
        }
        rb.send().await.context("Upstream-Anfrage fehlgeschlagen")
    }

    /// Antwort des Ursprungsservers in eine Slice-Datei schreiben (atomar per Umbenennen).
    async fn write_slice(
        &self,
        key: &str,
        gen: &str,
        n: u64,
        resp: reqwest::Response,
        expect: u64,
    ) -> Result<()> {
        let path = self.store.slice_path(key, gen, n);
        fs::create_dir_all(path.parent().unwrap()).await?;
        let part = path.with_extension("part");
        let mut w = BufWriter::with_capacity(1 << 20, fs::File::create(&part).await?);
        let mut got = 0u64;
        let mut stream = resp.bytes_stream();
        let result: Result<()> = async {
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.context("Upstream-Lesefehler")?;
                got += chunk.len() as u64;
                if got > expect {
                    bail!("Upstream lieferte mehr Daten als angefordert");
                }
                w.write_all(&chunk).await?;
            }
            w.flush().await?;
            if got != expect {
                bail!("Slice unvollständig: {got} von {expect} Bytes");
            }
            Ok(())
        }
        .await;
        drop(w);
        if let Err(e) = result {
            let _ = fs::remove_file(&part).await;
            return Err(e);
        }
        fs::rename(&part, &path).await?;
        self.stats.bytes_fetched.fetch_add(got, Relaxed);
        self.stats.cache_bytes.fetch_add(got, Relaxed);
        Ok(())
    }

    /// Erste Anfrage für ein Objekt: Slice 0 laden, Gesamtgröße ermitteln, Metadaten speichern.
    /// `Ok(None)` heißt: nicht cachebar (z. B. Server ignoriert Range) -> durchreichen.
    async fn probe(
        &self,
        key: &str,
        host: &str,
        path: &str,
        pq: &str,
        ua: Option<&str>,
    ) -> Result<Option<Meta>> {
        let _active = Active::new(&self.stats.active_fetches);
        let slice = self.cfg.slice_bytes();
        let resp = self
            .upstream_get(host, pq, Some(format!("bytes=0-{}", slice - 1)), ua, None)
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
        self.write_slice(key, &meta.gen, 0, resp, total.min(slice))
            .await?;
        self.store.save_meta(key, &meta).await?;
        if is_new {
            // Näherungswert; der nächste Aufräumlauf ermittelt die exakte Zahl
            self.stats.cache_objects.fetch_add(1, Relaxed);
        }
        Ok(Some(meta))
    }

    async fn ensure_meta(
        &self,
        key: &str,
        host: &str,
        path: &str,
        pq: &str,
        ua: Option<&str>,
    ) -> Result<Option<Meta>> {
        let lk = format!("{key}/meta");
        let lock = self.inflight.get(&lk);
        let res = async {
            let _g = lock.lock().await;
            if let Some(m) = self.store.load_meta(key).await {
                if !self.is_expired(&m) {
                    return Ok(Some(m));
                }
            }
            let r = self.probe(key, host, path, pq, ua).await;
            if matches!(r, Ok(None)) {
                self.store.invalidate(key).await;
            }
            r
        }
        .await;
        self.inflight.release(&lk, lock);
        res
    }

    async fn ensure_slice(
        &self,
        key: &str,
        meta: &Meta,
        pq: &str,
        ua: Option<&str>,
        n: u64,
    ) -> Result<()> {
        if self.store.slice_exists(key, &meta.gen, n).await {
            return Ok(());
        }
        let lk = format!("{key}/{}/{n}", meta.gen);
        let lock = self.inflight.get(&lk);
        let res = async {
            let _g = lock.lock().await;
            if self.store.slice_exists(key, &meta.gen, n).await {
                return Ok(());
            }
            let _active = Active::new(&self.stats.active_fetches);
            let (s, e) = meta.slice_range(n);
            let expect = e - s + 1;
            let if_range = meta
                .etag
                .as_deref()
                .filter(|t| !t.starts_with("W/"))
                .or(meta.last_modified.as_deref());
            let resp = self
                .upstream_get(&meta.host, pq, Some(format!("bytes={s}-{e}")), ua, if_range)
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
            self.write_slice(key, &meta.gen, n, resp, expect).await
        }
        .await;
        self.inflight.release(&lk, lock);
        res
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

pub async fn handle(
    app: Arc<App>,
    peer: SocketAddr,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let method = req.method().to_string();
    let path = req.uri().path().to_string();
    let range = header_string(req.headers(), header::RANGE);
    let mut host = String::new();

    app.stats.requests.fetch_add(1, Relaxed);
    let resp = match serve(&app, req, &mut host).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("{peer} {path}: {e:#}");
            text(502, "Bad Gateway", Some("ERROR"))
        }
    };

    let cache = resp
        .headers()
        .get("x-cache")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_string();
    match cache.as_str() {
        "BYPASS" => app.stats.bypass.fetch_add(1, Relaxed),
        "DENIED" => app.stats.denied.fetch_add(1, Relaxed),
        "ERROR" => app.stats.errors.fetch_add(1, Relaxed),
        _ => 0,
    };
    if path != "/healthz" {
        let bytes = if method == "HEAD" {
            0
        } else {
            resp.headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())
                .unwrap_or(0)
        };
        app.stats.push_log(LogEntry {
            t: now_millis(),
            client: peer.ip().to_string(),
            method,
            host,
            path,
            range,
            status: resp.status().as_u16(),
            cache,
            bytes,
        });
    }
    Ok(resp)
}

async fn serve(
    app: &Arc<App>,
    req: Request<Incoming>,
    log_host: &mut String,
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
    *log_host = host.clone();
    if !app.cfg.is_allowed(&host) {
        return Ok(text(403, "Host nicht erlaubt", Some("DENIED")));
    }

    let pq = if rest_q.is_empty() {
        path.clone()
    } else {
        format!("{path}?{rest_q}")
    };
    let range = header_string(req.headers(), header::RANGE);
    let ua = header_string(req.headers(), header::USER_AGENT);

    if app.cfg.is_bypass(&host) {
        return passthrough(app, &host, &pq, range.as_deref(), ua.as_deref(), head).await;
    }

    let key = Store::key(&host, &path);
    let meta = match app.store.load_meta(&key).await {
        Some(m) if !app.is_expired(&m) => m,
        _ => match app
            .ensure_meta(&key, &host, &path, &pq, ua.as_deref())
            .await?
        {
            Some(m) => m,
            None => {
                return passthrough(app, &host, &pq, range.as_deref(), ua.as_deref(), head).await
            }
        },
    };
    app.store.touch(&key).await;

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

    // Treffer = die ersten (höchstens 32) benötigten Slices liegen schon auf der Platte.
    let first = start / meta.slice;
    let last = end / meta.slice;
    let mut hit = true;
    for n in first..=last.min(first + 31) {
        if !app.store.slice_exists(&key, &meta.gen, n).await {
            hit = false;
            break;
        }
    }
    if hit {
        app.stats.hits.fetch_add(1, Relaxed);
    } else {
        app.stats.misses.fetch_add(1, Relaxed);
    }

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
    let stream = slice_stream(app.clone(), key, meta, pq, ua, start, end);
    Ok(b.body(stream_body(stream))?)
}

fn slice_stream(
    app: Arc<App>,
    key: String,
    meta: Meta,
    pq: String,
    ua: Option<String>,
    start: u64,
    end: u64,
) -> impl Stream<Item = io::Result<Bytes>> + Send + 'static {
    async_stream::try_stream! {
        for n in (start / meta.slice)..=(end / meta.slice) {
            app.ensure_slice(&key, &meta, &pq, ua.as_deref(), n)
                .await
                .map_err(|e| {
                    tracing::warn!("Slice {n} von {}{}: {e:#}", meta.host, meta.path);
                    app.stats.errors.fetch_add(1, Relaxed);
                    io::Error::other(e.to_string())
                })?;
            let (s_start, s_end) = meta.slice_range(n);
            let from = start.max(s_start) - s_start;
            let to = end.min(s_end) - s_start;
            let mut f = fs::File::open(app.store.slice_path(&key, &meta.gen, n)).await?;
            f.seek(SeekFrom::Start(from)).await?;
            let mut rs = ReaderStream::with_capacity(f.take(to - from + 1), 256 * 1024);
            while let Some(chunk) = rs.next().await {
                let chunk = chunk?;
                app.stats.bytes_served.fetch_add(chunk.len() as u64, Relaxed);
                yield chunk;
            }
        }
    }
}

/// Nicht cachebare Anfragen unverändert an den Ursprung weiterreichen.
async fn passthrough(
    app: &Arc<App>,
    host: &str,
    pq: &str,
    range: Option<&str>,
    ua: Option<&str>,
    head: bool,
) -> Result<Response<Body>> {
    let method = if head {
        reqwest::Method::HEAD
    } else {
        reqwest::Method::GET
    };
    let mut rb = app.upstream_request(method, host, pq, ua);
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
    let app = app.clone();
    let stream = resp.bytes_stream().map(move |r| {
        r.inspect(|c| {
            app.stats.bytes_served.fetch_add(c.len() as u64, Relaxed);
        })
        .map_err(io::Error::other)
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
    fn hosts() {
        assert!(valid_host("dl.delivery.mp.microsoft.com"));
        assert!(!valid_host("evil.com/../x"));
        assert!(!valid_host("a b"));
        assert!(!valid_host(""));
    }
}

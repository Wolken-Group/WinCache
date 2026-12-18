//! Web-Interface: statische Dateien und JSON-Schnittstelle (/api/…).
//!
//! Sicherheit: Anmeldung per Active Directory (siehe auth.rs), Sitzungs-Cookie (HttpOnly, SameSite=Strict, bei HTTPS
//! zusätzlich Secure), Rollen Administrator/Lesend, Schreibzugriffe nur mit Sonderheader und passendem Origin,
//! strenge Content-Security-Policy. Solange keine Anmeldung eingerichtet ist (Einrichtungsmodus), gelten alle Anfragen
//! vom Server selbst (Loopback) als Administrator – von anderen Rechnern aus ist nichts erreichbar.

use crate::{
    auth::{Role, Session, COOKIE_NAME},
    config::VERSION,
    proxy::{empty, full, App, Body},
    settings::{Snapshot, DEFAULT_ALLOWED, DEFAULT_BYPASS},
    statsq::{self, range, Range, ReqFilter},
    store::Store,
    tls,
    util::now_secs,
};
use anyhow::anyhow;
use http_body_util::{BodyExt, Limited};
use hyper::{body::Incoming, header, HeaderMap, Method, Request, Response};
use serde_json::{json, Map, Value};
use std::{
    collections::HashMap,
    convert::Infallible,
    net::SocketAddr,
    sync::{atomic::Ordering::Relaxed, Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const INDEX_HTML: &str = include_str!("../web/index.html");
const APP_JS: &str = include_str!("../web/app.js");
const STYLE_CSS: &str = include_str!("../web/style.css");
const FAVICON: &str = include_str!("../web/favicon.svg");

const MAX_JSON: usize = 1024 * 1024;
const MAX_UPLOAD: usize = 3 * 1024 * 1024;

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

// ---------------------------------------------------------------------------
// Antworten
// ---------------------------------------------------------------------------

struct ApiErr {
    status: u16,
    msg: String,
}

impl ApiErr {
    fn new(status: u16, msg: impl Into<String>) -> Self {
        Self {
            status,
            msg: msg.into(),
        }
    }
    fn bad(msg: impl Into<String>) -> Self {
        Self::new(400, msg)
    }
}

impl From<anyhow::Error> for ApiErr {
    fn from(e: anyhow::Error) -> Self {
        Self::new(500, format!("{e:#}"))
    }
}

type ApiResult = Result<Value, ApiErr>;

fn secure_headers(
    b: hyper::http::response::Builder,
    secure: bool,
) -> hyper::http::response::Builder {
    let _ = secure;
    b.header(header::CONTENT_SECURITY_POLICY, CSP)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header("x-frame-options", "DENY")
        .header("cross-origin-opener-policy", "same-origin")
        .header("cross-origin-resource-policy", "same-origin")
        .header(
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        )
}

fn json_response(secure: bool, code: u16, v: &Value, cookie: Option<String>) -> Response<Body> {
    let mut b = secure_headers(Response::builder().status(code), secure)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store");
    if let Some(c) = cookie {
        b = b.header(header::SET_COOKIE, c);
    }
    b.body(full(serde_json::to_vec(v).unwrap_or_default()))
        .unwrap()
}

fn asset(secure: bool, ctype: &'static str, body: &'static str) -> Response<Body> {
    secure_headers(Response::builder().status(200), secure)
        .header(header::CONTENT_TYPE, ctype)
        .header(header::CACHE_CONTROL, "no-cache")
        .body(full(body))
        .unwrap()
}

fn cookie_for(token: &str, secure: bool, clear: bool) -> String {
    let mut c = format!("{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Strict");
    if secure {
        c.push_str("; Secure");
    }
    if clear {
        c.push_str("; Max-Age=0");
    }
    c
}

// ---------------------------------------------------------------------------
// Hilfen
// ---------------------------------------------------------------------------

fn header_str(h: &HeaderMap, n: header::HeaderName) -> Option<&str> {
    h.get(n)?.to_str().ok()
}

fn cookie_token(h: &HeaderMap) -> String {
    for v in h.get_all(header::COOKIE) {
        let Ok(v) = v.to_str() else { continue };
        for part in v.split(';') {
            if let Some((k, val)) = part.trim().split_once('=') {
                if k == COOKIE_NAME {
                    return val.to_string();
                }
            }
        }
    }
    String::new()
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|x| u8::from_str_radix(x, 16).ok());
                if let Some(v) = h {
                    out.push(v);
                    i += 2;
                } else {
                    out.push(b'%');
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_query(q: Option<&str>) -> HashMap<String, String> {
    q.unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (pct_decode(k), pct_decode(v))
        })
        .collect()
}

fn host_is_local(h: &str) -> bool {
    let host = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        h.split(':').next().unwrap_or("")
    }
    .to_ascii_lowercase();
    host == "localhost" || host == "127.0.0.1" || host == "::1" || host.ends_with(".localhost")
}

/// Browser-Anfragen von anderen Seiten (CSRF) abweisen.
fn same_origin(h: &HeaderMap) -> bool {
    if let Some(v) = header_str(h, header::HeaderName::from_static("sec-fetch-site")) {
        if !matches!(v, "same-origin" | "none") {
            return false;
        }
    }
    if let Some(o) = header_str(h, header::ORIGIN) {
        let host = header_str(h, header::HOST).unwrap_or("");
        let o_host = o.split_once("://").map_or(o, |(_, r)| r);
        if o_host != host {
            return false;
        }
    }
    true
}

async fn read_json(req: Request<Incoming>, max: usize) -> Result<Value, ApiErr> {
    let body = Limited::new(req.into_body(), max)
        .collect()
        .await
        .map_err(|_| ApiErr::new(413, "Die Anfrage ist zu groß."))?
        .to_bytes();
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(&body).map_err(|_| ApiErr::bad("Die Anfrage ist kein gültiges JSON."))
}

fn obj(v: Value) -> Result<Map<String, Value>, ApiErr> {
    match v {
        Value::Object(m) => Ok(m),
        _ => Err(ApiErr::bad("Ein JSON-Objekt wird erwartet.")),
    }
}

fn s_field<'a>(m: &'a Map<String, Value>, k: &str) -> &'a str {
    m.get(k).and_then(|v| v.as_str()).unwrap_or("")
}

// Zwischenspeicher für schwere Abfragen: viele gleichzeitig geöffnete Dashboards belasten die Datenbank nur einmal.
type QCache = Mutex<HashMap<String, (Instant, Value)>>;

fn qcache() -> &'static QCache {
    static C: OnceLock<QCache> = OnceLock::new();
    C.get_or_init(Default::default)
}

async fn cached<F, Fut>(key: String, ttl: Duration, f: F) -> ApiResult
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Value>>,
{
    if let Some((t, v)) = qcache().lock().unwrap().get(&key) {
        if t.elapsed() < ttl {
            return Ok(v.clone());
        }
    }
    let v = f().await?;
    let mut m = qcache().lock().unwrap();
    if m.len() > 300 {
        m.retain(|_, (t, _)| t.elapsed() < Duration::from_secs(120));
        if m.len() > 300 {
            m.clear();
        }
    }
    m.insert(key, (Instant::now(), v.clone()));
    Ok(v)
}

// ---------------------------------------------------------------------------
// Anmeldung prüfen
// ---------------------------------------------------------------------------

struct Who {
    account: String,
    display: String,
    role: Role,
    /// Einrichtungsmodus (noch keine Anmeldung konfiguriert, Zugriff nur vom Server selbst)
    setup: bool,
}

enum Access {
    Granted(Who),
    /// Einrichtungsmodus, aber nicht vom Server selbst
    SetupRemote,
    /// Angemeldet, aber weder Administrator noch lesende Gruppe
    NoRole(Session),
    Anonymous,
}

fn authenticate(
    app: &App,
    snap: &Snapshot,
    h: &HeaderMap,
    peer: SocketAddr,
    touch: bool,
) -> Access {
    if !snap.s.login_configured() {
        let host_ok = header_str(h, header::HOST).is_none_or_local();
        return if peer.ip().is_loopback() && host_ok {
            Access::Granted(Who {
                account: "Einrichtung (lokal)".into(),
                display: "Einrichtung (lokal)".into(),
                role: Role::Admin,
                setup: true,
            })
        } else {
            Access::SetupRemote
        };
    }
    let token = cookie_token(h);
    let Some(sess) = app.auth.session(&token, &snap.s, touch) else {
        return Access::Anonymous;
    };
    match crate::auth::role_of(&sess, &snap.s, &app.boot.admins) {
        Some(role) => Access::Granted(Who {
            account: sess.account.clone(),
            display: if sess.display.is_empty() {
                sess.account.clone()
            } else {
                sess.display.clone()
            },
            role,
            setup: false,
        }),
        None => Access::NoRole(sess),
    }
}

trait HostCheck {
    fn is_none_or_local(&self) -> bool;
}

impl HostCheck for Option<&str> {
    fn is_none_or_local(&self) -> bool {
        match self {
            None => false,
            Some(h) => host_is_local(h),
        }
    }
}

fn need_admin(w: &Who) -> Result<(), ApiErr> {
    if w.role == Role::Admin {
        Ok(())
    } else {
        Err(ApiErr::new(
            403,
            "Dafür sind Administratorrechte nötig (Ihr Konto darf nur lesen).",
        ))
    }
}

// ---------------------------------------------------------------------------
// Einstieg
// ---------------------------------------------------------------------------

pub async fn handle(
    app: Arc<App>,
    peer: SocketAddr,
    secure: bool,
    req: Request<Incoming>,
) -> Result<Response<Body>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();

    let resp = match (method.clone(), path.as_str()) {
        (Method::GET | Method::HEAD, "/") | (Method::GET | Method::HEAD, "/index.html") => {
            asset(secure, "text/html; charset=utf-8", INDEX_HTML)
        }
        (Method::GET | Method::HEAD, "/app.js") => {
            asset(secure, "text/javascript; charset=utf-8", APP_JS)
        }
        (Method::GET | Method::HEAD, "/style.css") => {
            asset(secure, "text/css; charset=utf-8", STYLE_CSS)
        }
        (Method::GET | Method::HEAD, "/favicon.svg")
        | (Method::GET | Method::HEAD, "/favicon.ico") => asset(secure, "image/svg+xml", FAVICON),
        (Method::GET | Method::HEAD, "/healthz") => {
            secure_headers(Response::builder().status(200), secure)
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(full("ok"))
                .unwrap()
        }
        _ if path.starts_with("/api/") => api(&app, peer, secure, req).await,
        _ => secure_headers(Response::builder().status(404), secure)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(full("Nicht gefunden"))
            .unwrap(),
    };
    if method == Method::HEAD {
        let (parts, _) = resp.into_parts();
        return Ok(Response::from_parts(parts, empty()));
    }
    Ok(resp)
}

async fn api(
    app: &Arc<App>,
    peer: SocketAddr,
    secure: bool,
    req: Request<Incoming>,
) -> Response<Body> {
    let snap = app.hub.get();
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = parse_query(req.uri().query());
    let headers = req.headers().clone();
    let write = method != Method::GET;

    // Schreibende Anfragen: nur vom eigenen Frontend (Sonderheader + gleicher Ursprung)
    if write
        && (header_str(&headers, header::HeaderName::from_static("x-wincache")) != Some("1")
            || !same_origin(&headers))
    {
        return json_response(
            secure,
            403,
            &json!({"error": "Anfrage abgelehnt (fehlender Sicherheitsheader)."}),
            None,
        );
    }

    let result: Result<(Value, Option<String>), ApiErr> = async {
        // --- ohne Anmeldung ---
        match (method.clone(), path.as_str()) {
            (Method::GET, "/api/session") => {
                let poll = header_str(&headers, header::HeaderName::from_static("x-poll")) == Some("1");
                return Ok((session_info(app, &snap, &headers, peer, secure, !poll), None));
            }
            (Method::POST, "/api/login") => {
                return login(app, &snap, peer, secure, req).await;
            }
            (Method::POST, "/api/logout") => {
                let tok = cookie_token(&headers);
                if let Some(acc) = app.auth.logout(&tok) {
                    tracing::info!(target: "wincache::audit", "{acc} hat sich abgemeldet");
                }
                return Ok((json!({"ok": true}), Some(cookie_for("", secure, true))));
            }
            _ => {}
        }

        // --- mit Anmeldung ---
        let poll = header_str(&headers, header::HeaderName::from_static("x-poll")) == Some("1");
        let who = match authenticate(app, &snap, &headers, peer, !poll) {
            Access::Granted(w) => w,
            Access::SetupRemote => {
                return Err(ApiErr::new(
                    403,
                    "Die Anmeldung ist noch nicht eingerichtet. Bis dahin ist das Web-Interface nur auf dem Server selbst erreichbar (http://localhost).",
                ))
            }
            Access::NoRole(_) => {
                return Err(ApiErr::new(
                    403,
                    "Ihr Konto hat keinen Zugriff auf WinCache (weder Administrator noch lesende Gruppe).",
                ))
            }
            Access::Anonymous => return Err(ApiErr::new(401, "Bitte anmelden.")),
        };
        let v = route(app, &snap, &who, &method, &path, &query, req, peer).await?;
        Ok((v, None))
    }
    .await;

    match result {
        Ok((v, cookie)) => json_response(secure, 200, &v, cookie),
        Err(e) => json_response(secure, e.status, &json!({"error": e.msg}), None),
    }
}

fn session_info(
    app: &App,
    snap: &Snapshot,
    h: &HeaderMap,
    peer: SocketAddr,
    secure: bool,
    touch: bool,
) -> Value {
    let mut v = json!({
        "version": VERSION,
        "secure": secure,
        "https_available": app.tls.has_cert(),
        "domain": crate::auth::domain(&snap.s),
        "authenticated": false,
        "setup": !snap.s.login_configured(),
        "only_https": snap.s.login_only_https && !secure && !peer.ip().is_loopback(),
    });
    match authenticate(app, snap, h, peer, touch) {
        Access::Granted(w) => {
            v["authenticated"] = true.into();
            v["account"] = w.account.into();
            v["display"] = w.display.into();
            v["role"] = w.role.as_str().into();
            v["setup_mode"] = w.setup.into();
        }
        Access::SetupRemote => {
            v["setup_remote"] = true.into();
        }
        Access::NoRole(s) => {
            v["no_role"] = true.into();
            v["account"] = s.account.into();
        }
        Access::Anonymous => {}
    }
    v
}

async fn login(
    app: &Arc<App>,
    snap: &Snapshot,
    peer: SocketAddr,
    secure: bool,
    req: Request<Incoming>,
) -> Result<(Value, Option<String>), ApiErr> {
    if !snap.s.login_configured() {
        return Err(ApiErr::bad("Die Anmeldung ist noch nicht eingerichtet."));
    }
    if snap.s.login_only_https && !secure && !peer.ip().is_loopback() {
        return Err(ApiErr::new(
            403,
            "Die Anmeldung ist nur über HTTPS erlaubt. Bitte die https://-Adresse verwenden.",
        ));
    }
    let body = obj(read_json(req, 16 * 1024).await?)?;
    let ip = peer.ip().to_string();
    match app
        .auth
        .login(
            &snap.s,
            &ip,
            s_field(&body, "user"),
            s_field(&body, "password"),
            &app.boot.admins,
        )
        .await
    {
        Ok(ok) => Ok((
            json!({"ok": true, "account": ok.account, "display": ok.display, "role": ok.role.as_str()}),
            Some(cookie_for(&ok.token, secure, false)),
        )),
        Err(e) => Err(ApiErr::new(e.status, e.message)),
    }
}

// ---------------------------------------------------------------------------
// Routen
// ---------------------------------------------------------------------------

fn range_of(q: &HashMap<String, String>, default: &str) -> Range {
    range(q.get("range").map_or(default, String::as_str))
        .or_else(|| range(default))
        .unwrap()
}

fn qkey(path: &str, q: &HashMap<String, String>) -> String {
    let mut v: Vec<_> = q.iter().collect();
    v.sort();
    format!("{path}?{v:?}")
}

#[allow(clippy::too_many_arguments)]
async fn route(
    app: &Arc<App>,
    snap: &Arc<Snapshot>,
    who: &Who,
    method: &Method,
    path: &str,
    q: &HashMap<String, String>,
    req: Request<Incoming>,
    peer: SocketAddr,
) -> ApiResult {
    let page = q
        .get("page")
        .and_then(|p| p.parse::<i64>().ok())
        .unwrap_or(0);
    let ttl = |r: Range| Duration::from_secs(r.ttl_secs);
    let db = app.db.clone();
    match (method.as_str(), path) {
        // ---------- Lesen ----------
        ("GET", "/api/overview") => Ok(overview(app, snap).await),
        ("GET", "/api/series") => {
            let r = range_of(q, "24h");
            cached(qkey(path, q), ttl(r), || async move {
                statsq::series(&db, r).await
            })
            .await
        }
        ("GET", "/api/summary") => {
            let r = range_of(q, "24h");
            cached(qkey(path, q), ttl(r), || async move {
                statsq::summary(&db, r).await
            })
            .await
        }
        ("GET", "/api/clients") => {
            let r = range_of(q, "24h");
            let (qq, sort) = (
                q.get("q").cloned().unwrap_or_default(),
                q.get("sort").cloned().unwrap_or_else(|| "served".into()),
            );
            let desc = q.get("dir").map(String::as_str) != Some("asc");
            let per = q.get("per").and_then(|p| p.parse().ok()).unwrap_or(50);
            cached(qkey(path, q), ttl(r), || async move {
                statsq::clients(&db, r, &qq, &sort, desc, page, per).await
            })
            .await
        }
        ("GET", "/api/hosts") => {
            let r = range_of(q, "24h");
            cached(qkey(path, q), ttl(r), || async move {
                statsq::hosts(&db, r).await
            })
            .await
        }
        ("GET", "/api/objects/top") => {
            let r = range_of(q, "7d");
            let sort = q.get("sort").cloned().unwrap_or_default();
            cached(qkey(path, q), ttl(r), || async move {
                statsq::top_objects(&db, r, &sort).await
            })
            .await
        }
        ("GET", "/api/cache/objects") => Ok(cache_objects(app, q, page).await),
        ("GET", "/api/requests/live") => {
            let recent: Vec<_> = app
                .metrics
                .recent
                .lock()
                .unwrap()
                .iter()
                .rev()
                .cloned()
                .collect();
            let f = q.get("q").map(|s| s.to_lowercase()).unwrap_or_default();
            let items: Vec<_> = recent
                .into_iter()
                .filter(|e| {
                    f.is_empty()
                        || e.client.contains(&f)
                        || e.host.to_lowercase().contains(&f)
                        || e.path.to_lowercase().contains(&f)
                })
                .collect();
            Ok(json!({"items": items, "log_mode": snap.s.request_log}))
        }
        ("GET", "/api/requests") => {
            let f = ReqFilter {
                client: q.get("client").cloned().filter(|s| !s.is_empty()),
                host: q.get("host").cloned().filter(|s| !s.is_empty()),
                path: q.get("path").cloned().filter(|s| !s.is_empty()),
                cache: q
                    .get("cache")
                    .cloned()
                    .filter(|s| ["HIT", "MISS", "BYPASS", "DENIED", "ERROR"].contains(&s.as_str())),
                errors_only: q.get("errors").map(String::as_str) == Some("1"),
                hours: q.get("hours").and_then(|h| h.parse().ok()).unwrap_or(24),
                page,
            };
            let mut v = statsq::requests(&db, &f).await?;
            v["log_mode"] = snap.s.request_log.clone().into();
            Ok(v)
        }
        ("GET", "/api/logs") => {
            let level = q.get("level").and_then(|l| l.parse().ok()).unwrap_or(3);
            let audit = q.get("audit").map(String::as_str) == Some("1");
            let text = q.get("q").cloned().unwrap_or_default();
            Ok(statsq::logs(&db, level, &text, audit, page).await?)
        }
        ("GET", "/api/dbinfo") => {
            let v = cached("dbinfo".into(), Duration::from_secs(60), || async move {
                statsq::db_usage(&db).await
            })
            .await?;
            Ok(v)
        }
        ("GET", "/api/settings") => Ok(settings_view(app, snap)),
        ("GET", "/api/update") => Ok(app.updater.view()),
        ("GET", "/api/tls") => Ok(tls_view(app, snap)),

        // ---------- Schreiben (Administrator) ----------
        ("PATCH", "/api/settings") | ("POST", "/api/settings") => {
            need_admin(who)?;
            let body = obj(read_json(req, MAX_JSON).await?)?;
            save_settings(app, snap, who, body).await
        }
        ("POST", "/api/login/test") => {
            need_admin(who)?;
            let body = obj(read_json(req, MAX_JSON).await?)?;
            let s = app
                .hub
                .preview(&body)
                .map_err(|e| ApiErr::bad(format!("{e:#}")))?;
            let a = app.auth.clone();
            let r = tokio::task::spawn_blocking(move || a.test_connection(&s))
                .await
                .map_err(|e| anyhow!("{e}"))?;
            Ok(r)
        }
        ("POST", "/api/update/check") => {
            need_admin(who)?;
            app.updater
                .check(true)
                .await
                .map_err(|e| ApiErr::bad(crate::update::describe_error(&e)))?;
            Ok(app.updater.view())
        }
        ("POST", "/api/update/install") => {
            need_admin(who)?;
            let msg = app
                .updater
                .install()
                .await
                .map_err(|e| ApiErr::bad(crate::update::describe_error(&e)))?;
            tracing::info!(target: "wincache::audit", "{}: Update installiert/übergeben: {msg}", who.account);
            Ok(json!({"ok": true, "message": msg}))
        }
        ("POST", "/api/cache/purge") => {
            need_admin(who)?;
            let body = obj(read_json(req, MAX_JSON).await?)?;
            let a = app.clone();
            let (key, host) = (
                s_field(&body, "key").to_string(),
                s_field(&body, "host").to_string(),
            );
            let n = tokio::task::spawn_blocking(move || -> Result<usize, ApiErr> {
                if !key.is_empty() {
                    if !Store::valid_key(&key) {
                        return Err(ApiErr::bad("Ungültiger Schlüssel."));
                    }
                    a.store.remove_object(&key).map_err(|e| anyhow!("{e}"))?;
                    return Ok(1);
                }
                if host.is_empty() {
                    return Err(ApiErr::bad("Schlüssel oder Host fehlt."));
                }
                let mut n = 0;
                for o in a.store.scan().into_iter().filter(|o| o.host == host) {
                    if a.store.remove_object(&o.key).is_ok() {
                        n += 1;
                    }
                }
                Ok(n)
            })
            .await
            .map_err(|e| anyhow!("{e}"))??;
            let a = app.clone();
            let _ = tokio::task::spawn_blocking(move || a.refresh_usage()).await;
            tracing::info!(target: "wincache::audit", "{}: {n} Objekt(e) aus dem Cache entfernt", who.account);
            Ok(json!({"removed": n}))
        }
        ("POST", "/api/cache/clear") => {
            need_admin(who)?;
            let a = app.clone();
            tokio::task::spawn_blocking(move || {
                let r = a.store.clear();
                a.refresh_usage();
                r
            })
            .await
            .map_err(|e| anyhow!("{e}"))?
            .map_err(|e| anyhow!("{e}"))?;
            tracing::info!(target: "wincache::audit", "{}: Cache vollständig geleert", who.account);
            Ok(json!({"ok": true}))
        }
        ("POST", "/api/cache/sweep") => {
            need_admin(who)?;
            let a = app.clone();
            let info = tokio::task::spawn_blocking(move || crate::evict::sweep(&a))
                .await
                .map_err(|e| anyhow!("{e}"))?;
            Ok(
                json!({"evicted_objects": info.evicted_objects, "evicted_bytes": info.evicted_bytes}),
            )
        }
        ("POST", "/api/tls/upload") => {
            need_admin(who)?;
            need_dashboard_source(snap)?;
            let body = obj(read_json(req, MAX_UPLOAD).await?)?;
            let loaded = if let Some(b64) = body.get("pfx_b64").and_then(|v| v.as_str()) {
                use base64::Engine;
                let raw = base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|_| ApiErr::bad("Die PFX-Datei ist nicht lesbar (Base64)."))?;
                let pw = s_field(&body, "password").to_string();
                tokio::task::spawn_blocking(move || tls::parse_pfx(&raw, &pw))
                    .await
                    .map_err(|e| anyhow!("{e}"))?
            } else {
                let cert = s_field(&body, "cert_pem");
                let key = s_field(&body, "key_pem");
                tls::parse_pem(
                    cert.as_bytes(),
                    (!key.trim().is_empty()).then_some(key.as_bytes()),
                )
            }
            .map_err(|e| ApiErr::bad(format!("{e:#}")))?;
            let info = app
                .tls
                .install(&app.hub, &app.db, loaded, "hochgeladen")
                .await
                .map_err(|e| ApiErr::bad(format!("{e:#}")))?;
            tracing::info!(target: "wincache::audit", "{}: Zertifikat „{}“ hochgeladen (gültig bis {})",
                who.account, info.subject, info.not_after);
            Ok(tls_view(app, snap))
        }
        ("POST", "/api/tls/generate") => {
            need_admin(who)?;
            need_dashboard_source(snap)?;
            let body = obj(read_json(req, MAX_JSON).await?)?;
            let names: Vec<String> = body
                .get("names")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let days = body
                .get("days")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(825) as u32;
            let loaded =
                tokio::task::spawn_blocking(move || tls::generate_self_signed(&names, days))
                    .await
                    .map_err(|e| anyhow!("{e}"))?
                    .map_err(|e| ApiErr::bad(format!("{e:#}")))?;
            let info = app
                .tls
                .install(&app.hub, &app.db, loaded, "selbstsigniert")
                .await
                .map_err(|e| ApiErr::bad(format!("{e:#}")))?;
            tracing::info!(target: "wincache::audit", "{}: selbstsigniertes Zertifikat „{}“ erzeugt", who.account, info.subject);
            Ok(tls_view(app, snap))
        }
        ("DELETE", "/api/tls") => {
            need_admin(who)?;
            if snap.s.tls_source == "dashboard"
                && (snap.s.admin_https || !snap.s.cache_tls_listen.is_empty())
            {
                return Err(ApiErr::bad(
                    "Das Zertifikat wird noch verwendet. Bitte zuerst „HTTPS für das Web-Interface“ und den HTTPS-Port des Cache-Servers ausschalten.",
                ));
            }
            app.tls
                .remove(&app.hub, &app.db)
                .await
                .map_err(|e| ApiErr::bad(format!("{e:#}")))?;
            tracing::info!(target: "wincache::audit", "{}: Zertifikat gelöscht", who.account);
            Ok(tls_view(app, &app.hub.get()))
        }
        ("POST", "/api/restart") => {
            need_admin(who)?;
            tracing::info!(target: "wincache::audit", "{}: Neustart angefordert", who.account);
            app.restart_requested.store(true, Relaxed);
            let a = app.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(400)).await;
                a.shutdown.cancel();
            });
            Ok(json!({"ok": true}))
        }
        _ => {
            let _ = peer;
            Err(ApiErr::new(404, "Unbekannte Funktion."))
        }
    }
}

// ---------------------------------------------------------------------------
// Einzelne Antworten
// ---------------------------------------------------------------------------

async fn overview(app: &Arc<App>, snap: &Snapshot) -> Value {
    let m = &app.metrics;
    let l = |a: &std::sync::atomic::AtomicU64| a.load(Relaxed);
    let sweep = *m.last_sweep.lock().unwrap();
    let flush_err = m.last_flush_error.lock().unwrap().clone();
    let db_ok = tokio::time::timeout(Duration::from_secs(3), app.db.get())
        .await
        .is_ok_and(|r| r.is_ok());
    let listeners = app.listeners.lock().unwrap().clone();
    let upd = app.updater.view();
    json!({
        "version": VERSION,
        "now": now_secs(),
        "started": m.started,
        "live": {
            "requests": l(&m.requests), "hits": l(&m.hits), "misses": l(&m.misses), "bypass": l(&m.bypass),
            "denied": l(&m.denied), "errors": l(&m.errors), "bytes_served": l(&m.bytes_served),
            "bytes_hit": l(&m.bytes_hit), "bytes_upstream": l(&m.bytes_upstream),
            "active_requests": l(&m.active_requests), "active_conns": l(&m.active_conns),
            "active_fetches": l(&m.active_fetches), "conn_rejected": l(&m.conn_rejected),
        },
        "cache": {
            "bytes": l(&m.cache_bytes), "objects": l(&m.cache_objects), "max_bytes": snap.s.max_bytes(),
            "dir": app.cache_dir.display().to_string(), "last_sweep": sweep,
        },
        "db": {
            "ok": db_ok, "dropped_events": l(&m.dropped_events), "flush_errors": l(&m.flush_errors),
            "last_flush_ok": l(&m.last_flush_ok), "last_flush_error": flush_err,
        },
        "update": {
            "available": upd["update_available"].clone(),
            "latest": upd["latest"]["version"].clone(),
        },
        "listeners": listeners,
        "restart_required": app.started_cache_dir_setting != snap.s.cache_dir,
        "request_log": snap.s.request_log,
        "https": app.tls.has_cert(),
        "sessions": app.auth.session_count(),
    })
}

async fn cache_objects(app: &Arc<App>, q: &HashMap<String, String>, page: i64) -> Value {
    // `fresh=1`: Platte sofort neu abtasten (sonst höchstens 10 s alte Liste)
    let max_age = if q.get("fresh").map(String::as_str) == Some("1") {
        Duration::ZERO
    } else {
        Duration::from_secs(10)
    };
    let all = app.objects(max_age).await;
    let f = q.get("q").map(|s| s.to_lowercase()).unwrap_or_default();
    let mut items: Vec<_> = all
        .iter()
        .filter(|o| o.gen.is_some())
        .filter(|o| {
            f.is_empty() || o.host.to_lowercase().contains(&f) || o.path.to_lowercase().contains(&f)
        })
        .collect();
    let desc = q.get("dir").map(String::as_str) != Some("asc");
    match q.get("sort").map_or("access", String::as_str) {
        "size" => items.sort_by_key(|o| o.disk_bytes),
        "total" => items.sort_by_key(|o| o.total),
        "fetched" => items.sort_by_key(|o| o.fetched_at),
        "host" => items.sort_by(|a, b| a.host.cmp(&b.host).then(a.path.cmp(&b.path))),
        _ => items.sort_by_key(|o| o.last_access),
    }
    if desc {
        items.reverse();
    }
    let per = q
        .get("per")
        .and_then(|p| p.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(10, 200);
    let total = items.len();
    let start = (page.max(0) as usize).saturating_mul(per).min(total);
    let page_items: Vec<_> = items.into_iter().skip(start).take(per).collect();
    json!({
        "total": total, "page": page.max(0), "per": per, "items": page_items,
        "disk_bytes": all.iter().map(|o| o.disk_bytes).sum::<u64>(),
    })
}

fn settings_view(app: &App, snap: &Snapshot) -> Value {
    let (proxy_masked, proxy_creds) = crate::update::mask_proxy(&snap.update_proxy);
    let s = serde_json::to_value(&snap.s).unwrap_or(Value::Null);
    let listeners = app.listeners.lock().unwrap().clone();
    json!({
        "settings": s,
        "secrets": {
            "update_token_set": snap.update_token.is_some(),
            "update_proxy": proxy_masked,
            "update_proxy_has_credentials": proxy_creds,
        },
        "defaults": { "allow_hosts": DEFAULT_ALLOWED, "bypass_hosts": DEFAULT_BYPASS },
        "info": {
            "data_dir": app.boot.data_dir.display().to_string(),
            "cache_dir": app.cache_dir.display().to_string(),
            "restart_required": app.started_cache_dir_setting != snap.s.cache_dir,
            "database": app.db_description.clone(),
            "database_version": app.db_version.clone(),
            "emergency_admin_listen": app.boot.admin_listen.map(|a| a.to_string()),
            "emergency_no_https": app.boot.no_https,
            "emergency_admins": app.boot.admins.clone(),
            "package": app.updater.view()["package"].clone(),
        },
        "listeners": listeners,
        "request_log_modes": crate::settings::REQUEST_LOG_MODES,
    })
}

fn need_dashboard_source(snap: &Snapshot) -> Result<(), ApiErr> {
    if snap.s.tls_source == "dashboard" {
        Ok(())
    } else {
        Err(ApiErr::bad(
            "Die Zertifikatsquelle ist nicht „Web-Interface“. Bitte unter „Zertifikatsquelle“ zuerst „Hochladen oder erzeugen im Web-Interface“ wählen.",
        ))
    }
}

fn tls_view(app: &App, snap: &Snapshot) -> Value {
    json!({
        "certificate": app.tls.info(),
        "dashboard_certificate": app.tls.dashboard_info(),
        "status": app.tls.status(),
        "store_available": cfg!(windows),
        "admin_https": snap.s.admin_https,
        "cache_tls_listen": snap.s.cache_tls_listen,
        "no_https_flag": app.boot.no_https,
    })
}

/// Einstellungen speichern. Schlüssel, die die Anmeldung betreffen, werden vorher gegen den Domänencontroller geprüft,
/// damit man sich nicht aussperrt.
async fn save_settings(
    app: &Arc<App>,
    snap: &Arc<Snapshot>,
    who: &Who,
    body: Map<String, Value>,
) -> ApiResult {
    let force = body
        .get("force")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let patch = match body.get("settings") {
        Some(Value::Object(m)) => m.clone(),
        _ => return Err(ApiErr::bad("Es fehlen die zu ändernden Einstellungen.")),
    };
    let preview = app
        .hub
        .preview(&patch)
        .map_err(|e| ApiErr::bad(format!("{e:#}")))?;

    // Zertifikatsquelle: neue Quelle vor dem Speichern laden und prüfen, damit man sich nicht aussperrt.
    let tls_keys = [
        "tls_source",
        "tls_cert_file",
        "tls_key_file",
        "tls_store_match",
    ];
    let tls_changed = tls_keys.iter().any(|k| {
        patch.contains_key(*k)
            && serde_json::to_value(&preview)
                .ok()
                .and_then(|v| v.get(*k).cloned())
                != serde_json::to_value(&snap.s)
                    .ok()
                    .and_then(|v| v.get(*k).cloned())
    });
    let mut prepared = None;
    let has_cert = if tls_changed {
        let p = app
            .tls
            .prepare(&preview)
            .await
            .map_err(|e| ApiErr::bad(format!("Zertifikat: {e:#}")))?;
        let ok = p.is_some();
        prepared = Some(p);
        ok
    } else {
        app.tls.has_cert()
    };
    if preview.admin_https && !has_cert {
        return Err(ApiErr::bad(
            "HTTPS für das Web-Interface braucht ein Zertifikat. Bitte zuerst unter „HTTPS“ eines hochladen oder erzeugen bzw. die Quelle einrichten.",
        ));
    }
    if !preview.cache_tls_listen.is_empty() && !has_cert {
        return Err(ApiErr::bad(
            "Ein HTTPS-Port für den Cache-Server braucht ein Zertifikat. Bitte zuerst unter „HTTPS“ eines hochladen oder erzeugen bzw. die Quelle einrichten.",
        ));
    }

    let login_keys = [
        "login_domain",
        "login_server",
        "login_connection",
        "login_verify_cert",
    ];
    let login_changed = login_keys.iter().any(|k| {
        patch.contains_key(*k)
            && serde_json::to_value(&preview)
                .ok()
                .and_then(|v| v.get(*k).cloned())
                != serde_json::to_value(&snap.s)
                    .ok()
                    .and_then(|v| v.get(*k).cloned())
    });
    if login_changed && preview.login_configured() && !force {
        let (a, s) = (app.auth.clone(), preview.clone());
        let r = tokio::task::spawn_blocking(move || a.test_connection(&s))
            .await
            .map_err(|e| anyhow!("{e}"))?;
        if r["ok"] != true {
            let msg = r["message"]
                .as_str()
                .unwrap_or("Der Domänencontroller ist nicht erreichbar.");
            return Err(ApiErr::bad(format!(
                "Nicht gespeichert, damit Sie sich nicht aussperren: {msg}"
            )));
        }
    }

    let changed = app
        .hub
        .patch(patch.clone(), &who.account)
        .await
        .map_err(|e| ApiErr::bad(format!("{e:#}")))?;
    if let Some(p) = prepared {
        app.tls.use_prepared(&app.hub.get().s, p);
        app.hub.poke();
    }
    if !changed.is_empty() {
        let list: Vec<String> = changed
            .iter()
            .map(|k| match patch.get(k) {
                Some(v) if !k.contains("token") && !k.contains("proxy") && !k.contains("pem") => {
                    let t = v.to_string();
                    if t.chars().count() <= 60 {
                        format!("{k}={t}")
                    } else {
                        k.clone()
                    }
                }
                _ => k.clone(),
            })
            .collect();
        tracing::info!(target: "wincache::audit", "{}: Einstellungen geändert: {}", who.account, list.join(", "));
        if changed.iter().any(|k| k.starts_with("update_")) {
            app.updater.settings_changed();
        }
    }
    let new = app.hub.get();
    let mut v = settings_view(app, &new);
    v["changed"] = json!(changed);
    Ok(v)
}

// ---------------------------------------------------------------------------
// HTTP → HTTPS
// ---------------------------------------------------------------------------

/// Unverschlüsselte Anfrage auf dem HTTPS-Port: auf die https://-Adresse weiterleiten.
pub async fn redirect_to_https(stream: &mut tokio::net::TcpStream, app: &App) {
    let port = stream.local_addr().map_or(443, |a| a.port());
    let mut buf = vec![0u8; 4096];
    let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    let head = String::from_utf8_lossy(&buf[..n]).into_owned();
    let mut host = String::new();
    let mut path = "/".to_string();
    for (i, line) in head.split("\r\n").enumerate() {
        if i == 0 {
            if let Some(p) = line.split(' ').nth(1) {
                if p.starts_with('/')
                    && !p.starts_with("//")
                    && p.bytes().all(|b| b.is_ascii_graphic())
                {
                    path = p.to_string();
                }
            }
        } else if let Some(v) = line
            .strip_prefix("Host:")
            .or_else(|| line.strip_prefix("host:"))
        {
            host = v.trim().to_string();
        }
    }
    // nur den Namen übernehmen, nicht den Port; nur harmlose Zeichen
    let name: String = if let Some(rest) = host.strip_prefix('[') {
        format!("[{}]", rest.split(']').next().unwrap_or(""))
    } else {
        host.split(':').next().unwrap_or("").to_string()
    };
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':'));
    let _ = app;
    let resp = if ok {
        format!(
            "HTTP/1.1 308 Permanent Redirect\r\nLocation: https://{name}:{port}{path}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
    } else {
        "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
    };
    let _ = stream.write_all(resp.as_bytes()).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_parsing_and_decoding() {
        let q = parse_query(Some("q=10.1.&sort=served&text=a%20b+c%2F&x"));
        assert_eq!(q["q"], "10.1.");
        assert_eq!(q["text"], "a b c/");
        assert_eq!(q["x"], "");
        assert_eq!(pct_decode("%zz%4"), "%zz%4");
        assert_eq!(pct_decode("%C3%A4"), "ä");
    }

    #[test]
    fn local_hosts() {
        for h in [
            "localhost",
            "localhost:8080",
            "127.0.0.1:80",
            "[::1]:8080",
            "wincache.localhost",
        ] {
            assert!(host_is_local(h), "{h}");
        }
        for h in [
            "evil.example",
            "127.0.0.1.evil.example",
            "10.0.0.1:8080",
            "localhost.evil.com",
        ] {
            assert!(!host_is_local(h), "{h}");
        }
    }

    #[test]
    fn csrf_check() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "cache.firma.example:8080".parse().unwrap());
        assert!(same_origin(&h));
        h.insert(
            header::ORIGIN,
            "https://cache.firma.example:8080".parse().unwrap(),
        );
        assert!(same_origin(&h));
        h.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!same_origin(&h));
        let mut h2 = HeaderMap::new();
        h2.insert(header::HOST, "a:1".parse().unwrap());
        h2.insert("sec-fetch-site", "cross-site".parse().unwrap());
        assert!(!same_origin(&h2));
        h2.insert("sec-fetch-site", "same-origin".parse().unwrap());
        assert!(same_origin(&h2));
    }

    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            format!("a=1; {COOKIE_NAME}=tok123; b=2").parse().unwrap(),
        );
        assert_eq!(cookie_token(&h), "tok123");
        assert_eq!(cookie_token(&HeaderMap::new()), "");
        let c = cookie_for("t", true, false);
        assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict") && c.contains("Secure"));
        assert!(cookie_for("", false, true).contains("Max-Age=0"));
    }
}

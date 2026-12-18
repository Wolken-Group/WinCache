use crate::{
    config::VERSION,
    evict,
    proxy::{full, App, Body},
    stats::now_secs,
    update::SettingsReq,
};
use http_body_util::{BodyExt, Limited};
use hyper::{
    body::Incoming, header, http::HeaderMap, server::conn::http1, service::service_fn, Method,
    Request, Response,
};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use serde_json::json;
use std::{convert::Infallible, sync::atomic::Ordering::Relaxed, sync::Arc, time::Duration};
use tokio::net::TcpListener;

const INDEX: &str = include_str!("../web/index.html");

pub async fn serve(app: Arc<App>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let app = app.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| handle(app.clone(), req));
                    if let Err(e) = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await
                    {
                        tracing::debug!("Admin-Verbindung beendet: {e}");
                    }
                });
            }
            Err(e) => {
                tracing::warn!("Admin accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

fn json_status<T: Serialize>(code: u16, v: &T) -> Response<Body> {
    Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(full(serde_json::to_vec(v).unwrap_or_default()))
        .unwrap()
}

fn json<T: Serialize>(v: &T) -> Response<Body> {
    json_status(200, v)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                match std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok())
                {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_param(q: &str, name: &str) -> Option<String> {
    q.split('&').find_map(|p| {
        let (k, v) = p.split_once('=')?;
        (k == name).then(|| percent_decode(v))
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Schreibende Aktionen brauchen ein konfiguriertes Token im Header `x-admin-token`.
fn authorize(app: &App, headers: &HeaderMap) -> Result<(), Response<Body>> {
    let Some(token) = &app.cfg.admin_token else {
        return Err(json_status(
            403,
            &json!({"error": "Schreibzugriff deaktiviert – Token-Datei im Datenverzeichnis nicht verfügbar"}),
        ));
    };
    let given = headers
        .get("x-admin-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if constant_time_eq(given.as_bytes(), token.as_bytes()) {
        Ok(())
    } else {
        Err(json_status(401, &json!({"error": "Token falsch"})))
    }
}

async fn handle(app: Arc<App>, req: Request<Incoming>) -> Result<Response<Body>, Infallible> {
    Ok(route(app, req)
        .await
        .unwrap_or_else(|e| json_status(500, &json!({"error": e.to_string()}))))
}

async fn route(app: Arc<App>, req: Request<Incoming>) -> anyhow::Result<Response<Body>> {
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let s = &app.stats;

    Ok(match (req.method(), path.as_str()) {
        (&Method::GET, "/" | "/index.html") => Response::builder()
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'",
            )
            .body(full(INDEX))?,

        (&Method::GET, "/healthz") => crate::proxy::text(200, "ok", None),

        (&Method::GET, "/api/stats") => {
            let last_sweep = *s.last_sweep.lock().unwrap();
            json(&json!({
                "version": VERSION,
                "now": now_secs(),
                "uptime_secs": now_secs().saturating_sub(s.started),
                "requests": s.requests.load(Relaxed),
                "hits": s.hits.load(Relaxed),
                "misses": s.misses.load(Relaxed),
                "bypass": s.bypass.load(Relaxed),
                "denied": s.denied.load(Relaxed),
                "errors": s.errors.load(Relaxed),
                "bytes_served": s.bytes_served.load(Relaxed),
                "bytes_fetched": s.bytes_fetched.load(Relaxed),
                "active_fetches": s.active_fetches.load(Relaxed),
                "cache_bytes": s.cache_bytes.load(Relaxed),
                "cache_objects": s.cache_objects.load(Relaxed),
                "max_bytes": app.cfg.max_bytes(),
                "last_sweep": last_sweep,
                "write_enabled": app.cfg.admin_token.is_some(),
            }))
        }

        (&Method::GET, "/api/config") => json(&json!({
            "listen": app.cfg.listen.to_string(),
            "admin_listen": app.cfg.admin_listen.to_string(),
            "cache_dir": app.cfg.cache_path().display().to_string(),
            "data_dir": app.cfg.data_dir.display().to_string(),
            "max_bytes": app.cfg.max_bytes(),
            "slice_bytes": app.cfg.slice_bytes(),
            "max_age_days": app.cfg.max_age_days,
            "sweep_secs": app.cfg.sweep_secs,
            "evict_grace_secs": app.cfg.evict_grace_secs,
            "allowed": app.cfg.allowed_hosts(),
            "bypass": app.cfg.bypass_hosts(),
            "upstream": app.cfg.upstream_base.clone()
                .unwrap_or_else(|| format!("{}://<Origin-Host>", app.cfg.upstream_scheme)),
        })),

        (&Method::GET, "/api/update") => json(&app.updater.view()),

        (&Method::POST, "/api/update/check") => {
            // Nur lesend (fragt GitHub ab) – braucht kein Token; zu häufige Aufrufe werden gedrosselt.
            match app.updater.check(true).await {
                Ok(()) => json(&app.updater.view()),
                Err(e) => {
                    let mut v = app.updater.view();
                    v["error"] = json!(crate::update::describe_error(&e));
                    json_status(502, &v)
                }
            }
        }

        (&Method::POST, "/api/update/install") => {
            if let Err(r) = authorize(&app, req.headers()) {
                return Ok(r);
            }
            if app.updater.notify_only() {
                return Ok(json_status(403, &json!({"error": "Installation ist abgeschaltet (update-notify-only)"})));
            }
            match app.updater.install().await {
                Ok(msg) => json(&json!({"ok": true, "message": msg})),
                Err(e) => json_status(400, &json!({"error": crate::update::describe_error(&e)})),
            }
        }

        (&Method::POST, "/api/update/settings") => {
            if let Err(r) = authorize(&app, req.headers()) {
                return Ok(r);
            }
            if app.updater.locked() {
                return Ok(json_status(403, &json!({"error": "Die Update-Einstellungen sind gesperrt (update-lock)"})));
            }
            let (_, body) = req.into_parts();
            let bytes = match Limited::new(body, 16 * 1024).collect().await {
                Ok(c) => c.to_bytes(),
                Err(_) => return Ok(json_status(413, &json!({"error": "Anfrage zu groß"}))),
            };
            let parsed: SettingsReq = match serde_json::from_slice(&bytes) {
                Ok(p) => p,
                Err(_) => return Ok(json_status(400, &json!({"error": "Ungültiges JSON"}))),
            };
            match app.updater.update_settings(parsed) {
                Ok(()) => {
                    tracing::info!("Update-Einstellungen über das Web-Interface geändert (Repository: {})", app.updater.settings().repo);
                    json(&app.updater.view())
                }
                Err(e) => json_status(400, &json!({"error": e.to_string()})),
            }
        }

        (&Method::GET, "/api/requests") => {
            let log: Vec<_> = s.log.lock().unwrap().iter().rev().cloned().collect();
            json(&log)
        }

        (&Method::GET, "/api/history") => {
            let h: Vec<_> = s.history.lock().unwrap().iter().copied().collect();
            json(&h)
        }

        (&Method::GET, "/api/objects") => {
            let q = query_param(&query, "q").unwrap_or_default().to_lowercase();
            let limit = query_param(&query, "limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(200)
                .clamp(1, 1000);
            let store = app.store.clone();
            let all = tokio::task::spawn_blocking(move || store.scan()).await?;
            let total = all.iter().filter(|o| o.gen.is_some()).count();
            let mut v: Vec<_> = all
                .into_iter()
                .filter(|o| o.gen.is_some())
                .filter(|o| {
                    q.is_empty()
                        || o.host.contains(&q)
                        || o.path.to_lowercase().contains(&q)
                })
                .collect();
            v.sort_by_key(|o| std::cmp::Reverse(o.last_access));
            let matching = v.len();
            v.truncate(limit);
            json(&json!({"total": total, "matching": matching, "items": v}))
        }

        (&Method::POST, "/api/purge") => {
            if let Err(r) = authorize(&app, req.headers()) {
                return Ok(r);
            }
            let Some(key) = query_param(&query, "key") else {
                return Ok(json_status(400, &json!({"error": "key fehlt"})));
            };
            let a = app.clone();
            let res = tokio::task::spawn_blocking(move || {
                let r = a.store.remove_object(&key);
                a.refresh_usage();
                r
            })
            .await?;
            match res {
                Ok(()) => json(&json!({"ok": true})),
                Err(e) => json_status(400, &json!({"error": e.to_string()})),
            }
        }

        (&Method::POST, "/api/clear") => {
            if let Err(r) = authorize(&app, req.headers()) {
                return Ok(r);
            }
            let a = app.clone();
            let res = tokio::task::spawn_blocking(move || {
                let r = a.store.clear();
                a.refresh_usage();
                r
            })
            .await?;
            match res {
                Ok(()) => {
                    tracing::info!("Cache über das Web-Interface geleert");
                    json(&json!({"ok": true}))
                }
                Err(e) => json_status(500, &json!({"error": e.to_string()})),
            }
        }

        (&Method::POST, "/api/sweep") => {
            if let Err(r) = authorize(&app, req.headers()) {
                return Ok(r);
            }
            let a = app.clone();
            let info = tokio::task::spawn_blocking(move || evict::sweep(&a)).await?;
            json(&json!({"ok": true, "sweep": info}))
        }

        _ => json_status(404, &json!({"error": "nicht gefunden"})),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode() {
        assert_eq!(percent_decode("a%20b+c"), "a b c");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
        assert_eq!(
            query_param("q=ab%2Fc&limit=5", "q").as_deref(),
            Some("ab/c")
        );
        assert_eq!(query_param("q=1", "x"), None);
    }

    #[test]
    fn ct_eq() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}

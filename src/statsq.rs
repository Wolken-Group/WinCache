//! Abfragen für das Dashboard (PostgreSQL). Alle Auswertungen laufen in der Datenbank; das Web-Interface
//! bekommt nur fertig aggregierte, seitenweise Ausschnitte (auch bei 3000 Clients bleiben Antworten klein).

use crate::{
    db::{db_error_text, Db},
    metrics::{LAT_BUCKETS, LAT_EDGES_MS},
};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

fn me(e: tokio_postgres::Error) -> anyhow::Error {
    anyhow!("{}", db_error_text(&e))
}

async fn conn(db: &Db) -> Result<deadpool_postgres::Object> {
    db.get()
        .await
        .map_err(|e| anyhow!("Datenbank nicht erreichbar: {e}"))
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug)]
pub struct Range {
    pub name: &'static str,
    pub secs: i64,
    /// Breite eines Zeitabschnitts im Verlauf (Sekunden)
    pub step: i64,
    /// So lange darf ein zwischengespeichertes Ergebnis alt sein
    pub ttl_secs: u64,
}

pub fn range(name: &str) -> Option<Range> {
    Some(match name {
        "1h" => Range {
            name: "1h",
            secs: 3600,
            step: 60,
            ttl_secs: 4,
        },
        "6h" => Range {
            name: "6h",
            secs: 6 * 3600,
            step: 300,
            ttl_secs: 5,
        },
        "24h" => Range {
            name: "24h",
            secs: 86_400,
            step: 900,
            ttl_secs: 8,
        },
        "7d" => Range {
            name: "7d",
            secs: 7 * 86_400,
            step: 3600,
            ttl_secs: 30,
        },
        "30d" => Range {
            name: "30d",
            secs: 30 * 86_400,
            step: 6 * 3600,
            ttl_secs: 60,
        },
        _ => return None,
    })
}

/// Zeitreihe (Anfragen, Treffer, Bytes, Latenz) in gleich breiten Abschnitten.
pub async fn series(db: &Db, r: Range) -> Result<Value> {
    let c = conn(db).await?;
    let since = ((now() - r.secs) / r.step) * r.step;
    let rows = c
        .query(
            "SELECT (extract(epoch FROM ts)::bigint / $1) * $1 AS t,
                    coalesce(sum(requests),0)::bigint, coalesce(sum(hits),0)::bigint, coalesce(sum(misses),0)::bigint,
                    coalesce(sum(bypass),0)::bigint, coalesce(sum(denied),0)::bigint, coalesce(sum(errors),0)::bigint,
                    coalesce(sum(bytes_served),0)::bigint, coalesce(sum(bytes_hit),0)::bigint,
                    coalesce(sum(bytes_upstream),0)::bigint, coalesce(max(max_active),0)::bigint
             FROM metrics_minute WHERE ts >= to_timestamp($2::float8)
             GROUP BY 1 ORDER BY 1",
            &[&r.step, &(since as f64)],
        )
        .await
        .map_err(me)?;
    let lat_rows = c
        .query(
            "SELECT (extract(epoch FROM ts)::bigint / $1) * $1 AS t, bucket::int, sum(n)::bigint
             FROM latency_minute WHERE ts >= to_timestamp($2::float8) GROUP BY 1, 2 ORDER BY 1, 2",
            &[&r.step, &(since as f64)],
        )
        .await
        .map_err(me)?;
    let mut lat: std::collections::HashMap<i64, [i64; LAT_BUCKETS]> = Default::default();
    for row in &lat_rows {
        let t: i64 = row.get(0);
        let b: i32 = row.get(1);
        let n: i64 = row.get(2);
        if let Some(slot) = lat.entry(t).or_insert([0; LAT_BUCKETS]).get_mut(b as usize) {
            *slot += n;
        }
    }
    let mut by_t: std::collections::HashMap<i64, Vec<i64>> = Default::default();
    for row in &rows {
        let t: i64 = row.get(0);
        by_t.insert(t, (1..11).map(|i| row.get::<_, i64>(i)).collect());
    }
    // lückenlos: Abschnitte ohne Anfragen erscheinen als Nullen
    let mut points = Vec::new();
    let mut t = since;
    let end = now();
    while t <= end {
        let v = by_t.get(&t).cloned().unwrap_or_else(|| vec![0; 10]);
        let (p50, p95) = lat
            .get(&t)
            .map(|b| (percentile(b, 0.5), percentile(b, 0.95)))
            .unwrap_or((None, None));
        points.push(json!({
            "t": t, "requests": v[0], "hits": v[1], "misses": v[2], "bypass": v[3], "denied": v[4],
            "errors": v[5], "served": v[6], "hit_bytes": v[7], "upstream": v[8], "max_active": v[9],
            "p50": p50, "p95": p95,
        }));
        t += r.step;
    }
    Ok(json!({ "range": r.name, "step": r.step, "points": points }))
}

/// Obergrenze der Klasse, in der der Anteil `p` der Messwerte erreicht wird (ms).
pub fn percentile(b: &[i64; LAT_BUCKETS], p: f64) -> Option<u32> {
    let total: i64 = b.iter().sum();
    if total == 0 {
        return None;
    }
    let need = (total as f64 * p).ceil() as i64;
    let mut cum = 0;
    for (i, n) in b.iter().enumerate() {
        cum += n;
        if cum >= need {
            return Some(
                *LAT_EDGES_MS
                    .get(i)
                    .unwrap_or(&LAT_EDGES_MS[LAT_EDGES_MS.len() - 1]),
            );
        }
    }
    None
}

/// Summen über den Zeitraum plus Zahl der Clients.
pub async fn summary(db: &Db, r: Range) -> Result<Value> {
    let c = conn(db).await?;
    let since = (now() - r.secs) as f64;
    let row = c
        .query_one(
            "SELECT coalesce(sum(requests),0)::bigint, coalesce(sum(hits),0)::bigint, coalesce(sum(misses),0)::bigint,
                    coalesce(sum(bypass),0)::bigint, coalesce(sum(denied),0)::bigint, coalesce(sum(errors),0)::bigint,
                    coalesce(sum(bytes_served),0)::bigint, coalesce(sum(bytes_hit),0)::bigint,
                    coalesce(sum(bytes_upstream),0)::bigint, coalesce(max(max_active),0)::bigint
             FROM metrics_minute WHERE ts >= to_timestamp($1::float8)",
            &[&since],
        )
        .await
        .map_err(me)?;
    let clients: i64 = c
        .query_one(
            "SELECT count(DISTINCT client)::bigint FROM client_hourly WHERE hour >= date_trunc('hour', to_timestamp($1::float8))",
            &[&since],
        )
        .await
        .map_err(me)?
        .get(0);
    let g = |i: usize| row.get::<_, i64>(i);
    let (served, upstream) = (g(6), g(8));
    Ok(json!({
        "range": r.name, "requests": g(0), "hits": g(1), "misses": g(2), "bypass": g(3), "denied": g(4),
        "errors": g(5), "served": served, "hit_bytes": g(7), "upstream": upstream, "max_active": g(9),
        "saved": (served - upstream).max(0), "clients": clients,
    }))
}

fn clean_ip_query(q: &str) -> Option<String> {
    let q: String = q
        .trim()
        .chars()
        .filter(|c| c.is_ascii_hexdigit() || *c == '.' || *c == ':')
        .collect();
    (!q.is_empty()).then_some(q)
}

/// Clients (seitenweise, durchsuchbar nach IP-Anfang, sortierbar).
pub async fn clients(
    db: &Db,
    r: Range,
    q: &str,
    sort: &str,
    desc: bool,
    page: i64,
    per: i64,
) -> Result<Value> {
    let col = match sort {
        "requests" => "sum(requests)",
        "hits" => "sum(hits)",
        "errors" => "sum(errors)",
        "served" => "sum(bytes_served)",
        "saved" => "sum(bytes_hit)",
        "last" => "max(last_seen)",
        _ => "host(client)::inet",
    };
    let sql = format!(
        "SELECT host(client), coalesce(sum(requests),0)::bigint, coalesce(sum(hits),0)::bigint,
                coalesce(sum(misses),0)::bigint, coalesce(sum(bypass),0)::bigint, coalesce(sum(errors),0)::bigint,
                coalesce(sum(bytes_served),0)::bigint, coalesce(sum(bytes_hit),0)::bigint,
                extract(epoch FROM max(last_seen))::bigint, count(*) OVER ()::bigint
         FROM client_hourly
         WHERE hour >= date_trunc('hour', to_timestamp($1::float8)) AND ($2::text IS NULL OR host(client) LIKE $2 || '%')
         GROUP BY client ORDER BY {col} {} NULLS LAST, client LIMIT $3 OFFSET $4",
        if desc { "DESC" } else { "ASC" }
    );
    let c = conn(db).await?;
    let like = clean_ip_query(q);
    let per = per.clamp(5, 200);
    let rows = c
        .query(
            &sql,
            &[
                &((now() - r.secs) as f64),
                &like,
                &per,
                &(page.max(0) * per),
            ],
        )
        .await
        .map_err(me)?;
    let total = rows.first().map(|x| x.get::<_, i64>(9)).unwrap_or(0);
    let items: Vec<Value> = rows
        .iter()
        .map(|x| {
            json!({
                "client": x.get::<_, String>(0), "requests": x.get::<_, i64>(1), "hits": x.get::<_, i64>(2),
                "misses": x.get::<_, i64>(3), "bypass": x.get::<_, i64>(4), "errors": x.get::<_, i64>(5),
                "served": x.get::<_, i64>(6), "saved": x.get::<_, i64>(7), "last": x.get::<_, Option<i64>>(8),
            })
        })
        .collect();
    Ok(json!({ "range": r.name, "total": total, "page": page.max(0), "per": per, "items": items }))
}

pub async fn hosts(db: &Db, r: Range) -> Result<Value> {
    let c = conn(db).await?;
    let rows = c
        .query(
            "SELECT host, sum(requests)::bigint, sum(hits)::bigint, sum(misses)::bigint, sum(bypass)::bigint,
                    sum(errors)::bigint, sum(bytes_served)::bigint, sum(bytes_hit)::bigint, sum(bytes_upstream)::bigint
             FROM host_hourly WHERE hour >= date_trunc('hour', to_timestamp($1::float8))
             GROUP BY host ORDER BY sum(bytes_served) DESC LIMIT 100",
            &[&((now() - r.secs) as f64)],
        )
        .await
        .map_err(me)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|x| {
            json!({
                "host": x.get::<_, String>(0), "requests": x.get::<_, i64>(1), "hits": x.get::<_, i64>(2),
                "misses": x.get::<_, i64>(3), "bypass": x.get::<_, i64>(4), "errors": x.get::<_, i64>(5),
                "served": x.get::<_, i64>(6), "hit_bytes": x.get::<_, i64>(7), "upstream": x.get::<_, i64>(8),
            })
        })
        .collect();
    Ok(json!({ "range": r.name, "items": items }))
}

/// Meistgeladene Objekte (nach Tagen, nicht Stunden)
pub async fn top_objects(db: &Db, r: Range, sort: &str) -> Result<Value> {
    let col = if sort == "requests" {
        "sum(requests)"
    } else {
        "sum(bytes_served)"
    };
    let sql = format!(
        "SELECT key, host, path, max(size)::bigint, sum(requests)::bigint, sum(hits)::bigint, sum(bytes_served)::bigint
         FROM object_daily WHERE day >= (to_timestamp($1::float8))::date
         GROUP BY key, host, path ORDER BY {col} DESC LIMIT 50"
    );
    let c = conn(db).await?;
    let rows = c
        .query(&sql, &[&((now() - r.secs) as f64)])
        .await
        .map_err(me)?;
    let items: Vec<Value> = rows
        .iter()
        .map(|x| {
            json!({
                "key": x.get::<_, String>(0), "host": x.get::<_, String>(1), "path": x.get::<_, String>(2),
                "size": x.get::<_, i64>(3), "requests": x.get::<_, i64>(4), "hits": x.get::<_, i64>(5),
                "served": x.get::<_, i64>(6),
            })
        })
        .collect();
    Ok(json!({ "range": r.name, "items": items }))
}

fn like_escape(q: &str) -> String {
    q.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[derive(Default, Debug)]
pub struct ReqFilter {
    pub client: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub cache: Option<String>,
    pub errors_only: bool,
    pub hours: i64,
    pub page: i64,
}

/// Protokollierte Anfragen aus der Datenbank (je nach Einstellung nur Auswahl, siehe Anfrageprotokoll).
pub async fn requests(db: &Db, f: &ReqFilter) -> Result<Value> {
    let c = conn(db).await?;
    let per = 100i64;
    let rows = c
        .query(
            "SELECT extract(epoch FROM ts)::float8, host(client), method, host, path, byte_range, status::int, cache,
                    bytes, ttfb_ms, ms
             FROM request_log
             WHERE ts >= to_timestamp($1::float8)
               AND ($2::text IS NULL OR host(client) = $2)
               AND ($3::text IS NULL OR host ILIKE '%' || $3 || '%' ESCAPE '\\')
               AND ($4::text IS NULL OR path ILIKE '%' || $4 || '%' ESCAPE '\\')
               AND ($5::text IS NULL OR cache = $5)
               AND (NOT $6 OR cache = 'ERROR' OR status >= 400)
             ORDER BY ts DESC LIMIT $7 OFFSET $8",
            &[
                &((now() - f.hours.clamp(1, 24 * 90) * 3600) as f64),
                &f.client.as_deref().and_then(clean_ip_query),
                &f.host.as_deref().map(like_escape),
                &f.path.as_deref().map(like_escape),
                &f.cache,
                &f.errors_only,
                &(per + 1),
                &(f.page.max(0) * per),
            ],
        )
        .await
        .map_err(me)?;
    let more = rows.len() as i64 > per;
    let items: Vec<Value> = rows
        .iter()
        .take(per as usize)
        .map(|x| {
            json!({
                "t": (x.get::<_, f64>(0) * 1000.0) as u64, "client": x.get::<_, String>(1), "method": x.get::<_, String>(2),
                "host": x.get::<_, String>(3), "path": x.get::<_, String>(4), "range": x.get::<_, Option<String>>(5),
                "status": x.get::<_, i32>(6), "cache": x.get::<_, String>(7), "bytes": x.get::<_, i64>(8),
                "ttfb_ms": x.get::<_, i32>(9), "ms": x.get::<_, i32>(10),
            })
        })
        .collect();
    Ok(json!({ "page": f.page.max(0), "more": more, "items": items }))
}

/// Programmprotokoll (Meldungen des Servers und Änderungen an den Einstellungen)
pub async fn logs(db: &Db, max_level: i16, q: &str, audit_only: bool, page: i64) -> Result<Value> {
    let c = conn(db).await?;
    let per = 100i64;
    let q = q.trim();
    let rows = c
        .query(
            "SELECT extract(epoch FROM ts)::float8, level::int, target, message
             FROM app_log
             WHERE level <= $1 AND ($2::text IS NULL OR message ILIKE '%' || $2 || '%' ESCAPE '\\')
               AND (NOT $3 OR target = 'wincache::audit')
             ORDER BY ts DESC, id DESC LIMIT $4 OFFSET $5",
            &[
                &max_level.clamp(1, 3),
                &(!q.is_empty()).then(|| like_escape(q)),
                &audit_only,
                &(per + 1),
                &(page.max(0) * per),
            ],
        )
        .await
        .map_err(me)?;
    let more = rows.len() as i64 > per;
    let items: Vec<Value> = rows
        .iter()
        .take(per as usize)
        .map(|x| {
            json!({
                "t": (x.get::<_, f64>(0) * 1000.0) as u64, "level": x.get::<_, i32>(1),
                "target": x.get::<_, String>(2), "message": x.get::<_, String>(3),
            })
        })
        .collect();
    Ok(json!({ "page": page.max(0), "more": more, "items": items }))
}

/// Größe der Tabellen (Anzeige unter Einstellungen → Datenbank)
pub async fn db_usage(db: &Db) -> Result<Value> {
    let c = conn(db).await?;
    let size: i64 = c
        .query_one("SELECT pg_database_size(current_database())::bigint", &[])
        .await
        .map_err(me)?
        .get(0);
    let rows = c
        .query(
            "SELECT 'request_log', coalesce(sum(pg_total_relation_size(c.oid)),0)::bigint
               FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
              WHERE p.relname = 'request_log'
             UNION ALL
             SELECT t, pg_total_relation_size(t::regclass)::bigint
               FROM unnest(ARRAY['metrics_minute','latency_minute','client_hourly','host_hourly','object_daily','app_log']) t",
            &[],
        )
        .await
        .map_err(me)?;
    let tables: Vec<Value> = rows
        .iter()
        .map(|r| json!({ "table": r.get::<_, String>(0), "bytes": r.get::<_, i64>(1) }))
        .collect();
    Ok(json!({ "database_bytes": size, "tables": tables }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentiles_use_bucket_edges() {
        let mut b = [0i64; LAT_BUCKETS];
        assert_eq!(percentile(&b, 0.5), None);
        b[0] = 50; // ≤ 1 ms
        b[5] = 45; // ≤ 50 ms
        b[8] = 5; // ≤ 500 ms
        assert_eq!(percentile(&b, 0.5), Some(1));
        assert_eq!(percentile(&b, 0.95), Some(50));
        assert_eq!(percentile(&b, 1.0), Some(500));
        let mut slow = [0i64; LAT_BUCKETS];
        slow[LAT_BUCKETS - 1] = 3;
        assert_eq!(percentile(&slow, 0.5), Some(10_000));
    }

    #[test]
    fn ranges_and_query_cleaning() {
        assert_eq!(range("24h").unwrap().step, 900);
        assert!(range("1y").is_none());
        assert_eq!(clean_ip_query(" 10.1.%;drop ").as_deref(), Some("10.1.d"));
        assert_eq!(clean_ip_query("  "), None);
        assert_eq!(like_escape("a_b%c\\"), "a\\_b\\%c\\\\");
    }
}

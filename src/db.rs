//! PostgreSQL: Zugangsdaten (database.json oder WINCACHE_DATABASE_URL), Verbindungspool, Schema und Migrationen.
//!
//! Alles, was WinCache dauerhaft speichert (Einstellungen, Metriken, Statistiken, Protokolle, Zertifikat), liegt in der
//! Datenbank. Nur die Zugangsdaten zur Datenbank selbst stehen in `<data-dir>/database.json` (Kennwort verschlüsselt).

use crate::crypto::{write_private, Vault};
use anyhow::{anyhow, bail, Context, Result};
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use serde::{Deserialize, Serialize};
use std::{path::Path, str::FromStr, sync::Arc, time::Duration};
use tokio_postgres::config::SslMode;

pub const SSL_MODES: [&str; 6] = [
    "disable",
    "allow",
    "prefer",
    "require",
    "verify-ca",
    "verify-full",
];

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DbFile {
    pub host: String,
    pub port: u16,
    pub database: String,
    pub user: String,
    /// Verschlüsselt (siehe crypto.rs)
    pub password: String,
    pub sslmode: String,
}

pub fn db_file_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("database.json")
}

#[allow(clippy::too_many_arguments)]
pub fn save_db_file(
    data_dir: &Path,
    vault: &Vault,
    host: &str,
    port: u16,
    database: &str,
    user: &str,
    password: &str,
    sslmode: &str,
) -> Result<()> {
    if !SSL_MODES.contains(&sslmode) {
        bail!(
            "Unbekannter sslmode „{sslmode}“ (erlaubt: {})",
            SSL_MODES.join(", ")
        );
    }
    if host.trim().is_empty() || database.trim().is_empty() || user.trim().is_empty() {
        bail!("Server, Datenbank und Benutzer müssen angegeben werden");
    }
    let f = DbFile {
        host: host.trim().into(),
        port,
        database: database.trim().into(),
        user: user.trim().into(),
        password: vault.seal_text(password)?,
        sslmode: sslmode.into(),
    };
    std::fs::create_dir_all(data_dir)?;
    write_private(&db_file_path(data_dir), &serde_json::to_vec_pretty(&f)?)?;
    Ok(())
}

/// Verbindungsangaben samt der gewünschten Prüfung des Serverzertifikats.
#[derive(Clone)]
pub struct DbTarget {
    pub config: tokio_postgres::Config,
    pub sslmode: String,
}

impl DbTarget {
    /// Kurzbeschreibung ohne Kennwort (Anzeige und Protokoll)
    pub fn describe(&self) -> String {
        let host = self
            .config
            .get_hosts()
            .first()
            .map(|h| match h {
                tokio_postgres::config::Host::Tcp(t) => t.clone(),
                #[cfg(unix)]
                tokio_postgres::config::Host::Unix(p) => p.display().to_string(),
            })
            .unwrap_or_default();
        format!(
            "{}@{}:{}/{} (sslmode {})",
            self.config.get_user().unwrap_or(""),
            host,
            self.config.get_ports().first().copied().unwrap_or(5432),
            self.config.get_dbname().unwrap_or(""),
            self.sslmode
        )
    }
}

/// `sslmode=` aus einer Verbindungszeichenfolge lösen: tokio-postgres kennt nur disable/prefer/require.
fn split_sslmode(url: &str) -> (String, String) {
    let re = regex::Regex::new(r"([?&\s])sslmode=([A-Za-z-]+)").unwrap();
    if let Some(c) = re.captures(url) {
        let mode = c[2].to_ascii_lowercase();
        let lead = c[1].to_string();
        let cleaned = re.replace(url, |_: &regex::Captures| {
            if lead == "?" {
                "?".to_string()
            } else {
                String::new()
            }
        });
        let cleaned = cleaned.replace("?&", "?");
        let cleaned = cleaned.trim_end_matches('?').to_string();
        (cleaned, mode)
    } else {
        (url.to_string(), "prefer".into())
    }
}

fn apply_sslmode(cfg: &mut tokio_postgres::Config, mode: &str) -> Result<()> {
    cfg.ssl_mode(match mode {
        "disable" => SslMode::Disable,
        "allow" | "prefer" => SslMode::Prefer,
        "require" | "verify-ca" | "verify-full" => SslMode::Require,
        other => bail!("Unbekannter sslmode „{other}“"),
    });
    Ok(())
}

pub fn load_target(data_dir: &Path, vault: &Vault, url_override: Option<&str>) -> Result<DbTarget> {
    let mut target = if let Some(url) = url_override.filter(|u| !u.trim().is_empty()) {
        let (clean, mode) = split_sslmode(url.trim());
        let mut cfg = tokio_postgres::Config::from_str(&clean)
            .map_err(|e| anyhow!("WINCACHE_DATABASE_URL ist ungültig: {e}"))?;
        apply_sslmode(&mut cfg, &mode)?;
        DbTarget {
            config: cfg,
            sslmode: mode,
        }
    } else {
        let path = db_file_path(data_dir);
        let text = std::fs::read_to_string(&path).map_err(|e| {
            anyhow!(
                "Keine Datenbank eingerichtet ({}: {e}). Einrichten mit: wincache db-setup --host … --database … --user …",
                path.display()
            )
        })?;
        let f: DbFile = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .with_context(|| format!("{} ist beschädigt", path.display()))?;
        let mut cfg = tokio_postgres::Config::new();
        cfg.host(&f.host)
            .port(f.port)
            .dbname(&f.database)
            .user(&f.user)
            .password(vault.open_text(&f.password)?);
        apply_sslmode(&mut cfg, &f.sslmode)?;
        DbTarget {
            config: cfg,
            sslmode: f.sslmode,
        }
    };
    target.config.connect_timeout(Duration::from_secs(15));
    target.config.application_name("WinCache");
    target.config.options("-c timezone=UTC");
    Ok(target)
}

// ---------------------------------------------------------------------------
// TLS zur Datenbank
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(crate) struct NoVerify(pub(crate) Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _e: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Einmalig beim Start aufrufen: macht ring zum Standard-Kryptoanbieter von rustls.
#[allow(deprecated)]
pub fn install_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

#[allow(deprecated)]
pub fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    install_crypto_provider();
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

fn client_tls(verify: bool) -> rustls::ClientConfig {
    let prov = crypto_provider();
    if verify {
        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(c);
        }
        rustls::ClientConfig::builder_with_provider(prov)
            .with_safe_default_protocol_versions()
            .expect("TLS-Versionen")
            .with_root_certificates(roots)
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder_with_provider(prov.clone())
            .with_safe_default_protocol_versions()
            .expect("TLS-Versionen")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(prov)))
            .with_no_client_auth()
    }
}

pub fn make_tls(sslmode: &str) -> tokio_postgres_rustls::MakeRustlsConnect {
    tokio_postgres_rustls::MakeRustlsConnect::new(client_tls(matches!(
        sslmode,
        "verify-ca" | "verify-full"
    )))
}

// ---------------------------------------------------------------------------
// Pool
// ---------------------------------------------------------------------------

pub type Db = Pool;

pub fn make_pool(target: &DbTarget, max_size: usize) -> Result<Db> {
    let mgr = Manager::from_config(
        target.config.clone(),
        make_tls(&target.sslmode),
        ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        },
    );
    Pool::builder(mgr)
        .max_size(max_size)
        .wait_timeout(Some(Duration::from_secs(10)))
        .create_timeout(Some(Duration::from_secs(15)))
        .recycle_timeout(Some(Duration::from_secs(10)))
        .runtime(deadpool_postgres::Runtime::Tokio1)
        .build()
        .map_err(|e| anyhow!("Datenbankpool: {e}"))
}

/// Eine einzelne Verbindung (Tests der Zugangsdaten, Migration)
pub async fn connect_once(target: &DbTarget) -> Result<tokio_postgres::Client> {
    let (client, conn) = target
        .config
        .connect(make_tls(&target.sslmode))
        .await
        .map_err(|e| {
            anyhow!(
                "Verbindung zur Datenbank fehlgeschlagen: {}",
                db_error_text(&e)
            )
        })?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(client)
}

pub fn db_error_text(e: &tokio_postgres::Error) -> String {
    match e.as_db_error() {
        Some(d) => format!("{} ({})", d.message(), d.code().code()),
        None => {
            let mut s = e.to_string();
            let mut src = std::error::Error::source(e);
            while let Some(c) = src {
                s.push_str(": ");
                s.push_str(&c.to_string());
                src = c.source();
            }
            s
        }
    }
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

const MIGRATIONS: &[&str] = &[
    // 1: Grundschema
    r#"
CREATE TABLE settings (
    key        text PRIMARY KEY,
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by text
);
CREATE TABLE secrets (
    name       text PRIMARY KEY,
    data       bytea NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE tls_certificate (
    id          smallint PRIMARY KEY CHECK (id = 1),
    chain_pem   text NOT NULL,
    source      text NOT NULL,
    subject     text,
    issuer      text,
    not_before  timestamptz,
    not_after   timestamptz,
    fingerprint text,
    names       text[] NOT NULL DEFAULT '{}',
    updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE metrics_minute (
    ts             timestamptz PRIMARY KEY,
    requests       integer NOT NULL DEFAULT 0,
    hits           integer NOT NULL DEFAULT 0,
    misses         integer NOT NULL DEFAULT 0,
    bypass         integer NOT NULL DEFAULT 0,
    denied         integer NOT NULL DEFAULT 0,
    errors         integer NOT NULL DEFAULT 0,
    bytes_served   bigint  NOT NULL DEFAULT 0,
    bytes_hit      bigint  NOT NULL DEFAULT 0,
    bytes_upstream bigint  NOT NULL DEFAULT 0,
    max_active     integer NOT NULL DEFAULT 0
);
CREATE TABLE latency_minute (
    ts     timestamptz NOT NULL,
    bucket smallint NOT NULL,
    n      integer NOT NULL,
    PRIMARY KEY (ts, bucket)
);
CREATE TABLE client_hourly (
    hour         timestamptz NOT NULL,
    client       inet NOT NULL,
    requests     integer NOT NULL DEFAULT 0,
    hits         integer NOT NULL DEFAULT 0,
    misses       integer NOT NULL DEFAULT 0,
    bypass       integer NOT NULL DEFAULT 0,
    errors       integer NOT NULL DEFAULT 0,
    bytes_served bigint  NOT NULL DEFAULT 0,
    bytes_hit    bigint  NOT NULL DEFAULT 0,
    last_seen    timestamptz NOT NULL,
    PRIMARY KEY (hour, client)
);
CREATE INDEX client_hourly_client ON client_hourly (client, hour DESC);
CREATE TABLE host_hourly (
    hour           timestamptz NOT NULL,
    host           text NOT NULL,
    requests       integer NOT NULL DEFAULT 0,
    hits           integer NOT NULL DEFAULT 0,
    misses         integer NOT NULL DEFAULT 0,
    bypass         integer NOT NULL DEFAULT 0,
    errors         integer NOT NULL DEFAULT 0,
    bytes_served   bigint  NOT NULL DEFAULT 0,
    bytes_hit      bigint  NOT NULL DEFAULT 0,
    bytes_upstream bigint  NOT NULL DEFAULT 0,
    PRIMARY KEY (hour, host)
);
CREATE TABLE object_daily (
    day          date NOT NULL,
    key          text NOT NULL,
    host         text NOT NULL,
    path         text NOT NULL,
    size         bigint NOT NULL DEFAULT 0,
    requests     integer NOT NULL DEFAULT 0,
    hits         integer NOT NULL DEFAULT 0,
    bytes_served bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (day, key)
);
CREATE TABLE app_log (
    id      bigserial PRIMARY KEY,
    ts      timestamptz NOT NULL DEFAULT now(),
    level   smallint NOT NULL,
    target  text NOT NULL,
    message text NOT NULL
);
CREATE INDEX app_log_ts ON app_log (ts DESC);
CREATE TABLE request_log (
    ts       timestamptz NOT NULL,
    client   inet NOT NULL,
    method   text NOT NULL,
    host     text NOT NULL,
    path     text NOT NULL,
    byte_range text,
    status   smallint NOT NULL,
    cache    text NOT NULL,
    bytes    bigint NOT NULL,
    ttfb_ms  integer NOT NULL,
    ms       integer NOT NULL
) PARTITION BY RANGE (ts);
CREATE INDEX request_log_ts ON request_log (ts DESC);
CREATE INDEX request_log_client ON request_log (client, ts DESC);

-- Legt die Tagespartitionen des Anfrageprotokolls an (gestern bis übermorgen) und löscht Partitionen
-- älter als keep_days. Das Löschen einer Partition ist praktisch kostenlos (kein DELETE über Millionen Zeilen).
CREATE FUNCTION wc_maintain_request_log(keep_days integer) RETURNS void AS $$
DECLARE
    d    date;
    part text;
    r    record;
BEGIN
    FOR d IN SELECT g::date FROM generate_series(current_date - 1, current_date + 2, interval '1 day') g LOOP
        part := 'request_log_' || to_char(d, 'YYYYMMDD');
        EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF request_log FOR VALUES FROM (%L) TO (%L)',
                       part, d::timestamptz, (d + 1)::timestamptz);
    END LOOP;
    FOR r IN
        SELECT c.relname
        FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        JOIN pg_class p ON p.oid = i.inhparent
        WHERE p.relname = 'request_log' AND c.relname ~ '^request_log_[0-9]{8}$'
    LOOP
        IF to_date(substring(r.relname FROM '[0-9]{8}$'), 'YYYYMMDD') < current_date - keep_days THEN
            EXECUTE format('DROP TABLE %I', r.relname);
        END IF;
    END LOOP;
END;
$$ LANGUAGE plpgsql;
"#,
];

/// Schema anlegen bzw. auf den neuesten Stand bringen. Mehrere Instanzen starten sich gegenseitig nicht ins Gehege.
pub async fn migrate(client: &mut tokio_postgres::Client) -> Result<()> {
    client
        .batch_execute("SELECT pg_advisory_lock(727001)")
        .await
        .map_err(|e| anyhow!("Sperre für die Migration: {}", db_error_text(&e)))?;
    let res = migrate_locked(client).await;
    let _ = client
        .batch_execute("SELECT pg_advisory_unlock(727001)")
        .await;
    res
}

async fn migrate_locked(client: &mut tokio_postgres::Client) -> Result<()> {
    client
        .batch_execute(
            "CREATE TABLE IF NOT EXISTS schema_version (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())",
        )
        .await
        .map_err(|e| anyhow!("Schemaversion: {}", db_error_text(&e)))?;
    let current: i32 = client
        .query_one("SELECT coalesce(max(version), 0) FROM schema_version", &[])
        .await
        .map_err(|e| anyhow!("Schemaversion: {}", db_error_text(&e)))?
        .get(0);
    let newest = MIGRATIONS.len() as i32;
    if current > newest {
        bail!("Die Datenbank wurde von einer neueren WinCache-Version angelegt (Schema {current}, diese Version kennt {newest}). Bitte WinCache aktualisieren.");
    }
    for (i, sql) in MIGRATIONS.iter().enumerate() {
        let v = i as i32 + 1;
        if v <= current {
            continue;
        }
        let tx = client
            .transaction()
            .await
            .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        tx.batch_execute(sql)
            .await
            .map_err(|e| anyhow!("Migration {v} fehlgeschlagen: {}", db_error_text(&e)))?;
        tx.execute("INSERT INTO schema_version (version) VALUES ($1)", &[&v])
            .await
            .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        tx.commit()
            .await
            .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        tracing::info!("Datenbankschema auf Version {v} gebracht");
    }
    Ok(())
}

/// Server-Version der Datenbank (Anzeige und Prüfung auf PostgreSQL ≥ 14 wegen date_bin)
pub async fn server_version(client: &tokio_postgres::Client) -> Result<(i32, String)> {
    let row = client
        .query_one(
            "SELECT current_setting('server_version_num')::int, version()",
            &[],
        )
        .await
        .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
    Ok((row.get(0), row.get(1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sslmode_is_split_from_urls() {
        assert_eq!(
            split_sslmode("postgresql://u:p@h/db?sslmode=verify-full"),
            (
                "postgresql://u:p@h/db".to_string(),
                "verify-full".to_string()
            )
        );
        assert_eq!(
            split_sslmode("postgresql://u:p@h/db?application_name=x&sslmode=require"),
            (
                "postgresql://u:p@h/db?application_name=x".to_string(),
                "require".to_string()
            )
        );
        assert_eq!(
            split_sslmode("postgresql://u:p@h/db?sslmode=disable&connect_timeout=3"),
            (
                "postgresql://u:p@h/db?connect_timeout=3".to_string(),
                "disable".to_string()
            )
        );
        assert_eq!(
            split_sslmode("host=h user=u sslmode=disable dbname=d"),
            ("host=h user=u dbname=d".to_string(), "disable".to_string())
        );
        assert_eq!(split_sslmode("postgresql://h/db").1, "prefer");
    }

    #[test]
    fn db_file_roundtrip_hides_password() {
        let dir = std::env::temp_dir().join(format!("wc-db-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let v = Vault::for_tests();
        save_db_file(
            &dir,
            &v,
            "db.example",
            5433,
            "wincache",
            "wc",
            "geheim",
            "require",
        )
        .unwrap();
        let raw = std::fs::read_to_string(db_file_path(&dir)).unwrap();
        assert!(!raw.contains("geheim"));
        let t = load_target(&dir, &v, None).unwrap();
        assert_eq!(t.config.get_password(), Some(&b"geheim"[..]));
        assert_eq!(t.config.get_ports(), &[5433]);
        assert_eq!(t.sslmode, "require");
        assert!(!t.describe().contains("geheim"));
        assert!(save_db_file(&dir, &v, "h", 1, "d", "u", "p", "komisch").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

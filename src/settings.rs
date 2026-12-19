//! Einstellungen: liegen in PostgreSQL (Tabellen `settings` und `secrets`) und lassen sich nur im Web-Interface ändern.
//! Änderungen gelten sofort (die Listener werden bei Bedarf neu gebunden), ohne Neustart.
//! Geheimnisse (GitHub-Token, Proxy mit Zugangsdaten, privater TLS-Schlüssel) liegen verschlüsselt in `secrets`.

use crate::{
    crypto::Vault,
    db::{db_error_text, Db},
};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
};
use tokio::sync::watch;

/// Hosts, die standardmäßig gecacht werden (Suffix-Match, siehe
/// "Microsoft Connected Cache content and services endpoints").
pub const DEFAULT_ALLOWED: &[&str] = &[
    "delivery.mp.microsoft.com",
    "windowsupdate.com",
    "officecdn.microsoft.com",
    "officecdn.microsoft.com.edgesuite.net",
    "cdn.office.net",
    "static.microsoft",
];

/// Hosts mit veränderlichem Inhalt (Zertifikatslisten): immer durchreichen, nie cachen.
pub const DEFAULT_BYPASS: &[&str] = &["ctldl.windowsupdate.com"];

pub const DEFAULT_UPDATE_REPO: &str = "Wolken-Group/WinCache";

pub const REQUEST_LOG_MODES: [&str; 4] = ["off", "errors", "nonhits", "all"];

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Settings {
    // --- Cache-Server -------------------------------------------------------------
    pub cache_listen: String,
    /// Optionaler zusätzlicher HTTPS-Port für den Cache-Server ("" = aus)
    pub cache_tls_listen: String,
    /// Cache-Verzeichnis ("" = <Datenverzeichnis>/cache); Änderung wirkt erst nach einem Neustart
    pub cache_dir: String,
    pub max_size_mb: u64,
    pub slice_kb: u64,
    pub max_age_days: u64,
    pub allow_hosts: Vec<String>,
    pub bypass_hosts: Vec<String>,
    pub upstream_scheme: String,
    pub upstream_concurrency: u32,
    pub max_connections: u32,
    /// Höchstzahl gleichzeitiger Verbindungen je Client-Adresse am Cache-Port (0 = unbegrenzt)
    pub max_connections_per_ip: u32,
    /// Läuft das Senden an einen Client so lange ohne Fortschritt, wird die Verbindung beendet (0 = aus)
    pub client_write_timeout_secs: u64,
    pub sweep_secs: u64,
    pub evict_grace_secs: u64,
    // --- Statistik und Protokolle -------------------------------------------------
    pub request_log: String,
    pub retain_requests_days: u32,
    pub retain_minute_days: u32,
    pub retain_detail_days: u32,
    pub retain_log_days: u32,
    // --- Update -------------------------------------------------------------------
    pub update_repo: String,
    pub update_prereleases: bool,
    pub update_auto: bool,
    pub update_check_hours: u64,
    pub update_notify_only: bool,
    /// Zusätzliche vertrauenswürdige Zertifizierungsstellen (PEM) für die Update-Abfrage
    pub update_ca_pem: String,
    /// Öffentlicher Schlüssel (PEM, Ed25519/RSA/ECDSA) zur Signaturprüfung von Updates; leer = keine Prüfung
    pub update_pubkey_pem: String,
    // --- Web-Interface ------------------------------------------------------------
    pub admin_listen: String,
    pub admin_https: bool,
    // --- HTTPS-Zertifikat ---------------------------------------------------------
    /// Woher das Zertifikat kommt: "dashboard" (Web-Interface, Standard), "files" (PEM-Dateien) oder "store"
    /// (Windows-Zertifikatsspeicher des Computers)
    pub tls_source: String,
    /// PEM-Datei mit Zertifikat (und Kette); bei Quelle "files"
    pub tls_cert_file: String,
    /// PEM-Datei mit dem privaten Schlüssel ("" = Schlüssel steht in der Zertifikatsdatei)
    pub tls_key_file: String,
    /// Fingerabdruck (SHA-1/SHA-256) oder Name des Zertifikats im Speicher "Eigene Zertifikate" des Computers
    pub tls_store_match: String,
    // --- Anmeldung (Active Directory) ---------------------------------------------
    pub login_domain: String,
    pub login_server: String,
    pub login_connection: String,
    pub login_verify_cert: bool,
    pub login_admins: Vec<String>,
    pub login_viewers: Vec<String>,
    pub login_idle_minutes: u32,
    pub login_max_hours: u32,
    pub login_only_https: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            cache_listen: "0.0.0.0:80".into(),
            cache_tls_listen: String::new(),
            cache_dir: String::new(),
            max_size_mb: 102_400,
            slice_kb: 1024,
            max_age_days: 30,
            allow_hosts: vec![],
            bypass_hosts: vec![],
            upstream_scheme: "http".into(),
            upstream_concurrency: 128,
            max_connections: 4000,
            max_connections_per_ip: 0,
            client_write_timeout_secs: 120,
            sweep_secs: 600,
            evict_grace_secs: 120,
            request_log: "nonhits".into(),
            retain_requests_days: 7,
            retain_minute_days: 30,
            retain_detail_days: 90,
            retain_log_days: 30,
            update_repo: DEFAULT_UPDATE_REPO.into(),
            update_prereleases: false,
            update_auto: false,
            update_check_hours: 6,
            update_notify_only: false,
            update_ca_pem: String::new(),
            update_pubkey_pem: String::new(),
            admin_listen: "0.0.0.0:8080".into(),
            admin_https: false,
            tls_source: "dashboard".into(),
            tls_cert_file: String::new(),
            tls_key_file: String::new(),
            tls_store_match: String::new(),
            login_domain: String::new(),
            login_server: String::new(),
            login_connection: "signiert".into(),
            login_verify_cert: false,
            login_admins: vec![],
            login_viewers: vec![],
            login_idle_minutes: 60,
            login_max_hours: 12,
            login_only_https: false,
        }
    }
}

pub fn host_matches(host: &str, suffix: &str) -> bool {
    let s = suffix
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_ascii_lowercase();
    !s.is_empty() && (host == s || host.ends_with(&format!(".{s}")))
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with('.')
        && !h.ends_with('.')
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn clean_hosts(list: &[String], what: &str) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let h = raw
            .trim()
            .trim_start_matches("*.")
            .trim_start_matches('.')
            .to_ascii_lowercase();
        if h.is_empty() {
            continue;
        }
        if !valid_hostname(&h) {
            bail!("{what}: „{raw}“ ist kein gültiger Hostname");
        }
        if !out.contains(&h) {
            out.push(h);
        }
    }
    if out.len() > 200 {
        bail!("{what}: höchstens 200 Einträge");
    }
    Ok(out)
}

fn clean_list(list: &[String], what: &str, max: usize) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if t.len() > 256 || t.chars().any(char::is_control) {
            bail!("{what}: ungültiger Eintrag");
        }
        if !out.iter().any(|o| o.eq_ignore_ascii_case(t)) {
            out.push(t.to_string());
        }
    }
    if out.len() > max {
        bail!("{what}: höchstens {max} Einträge");
    }
    Ok(out)
}

fn range<T: PartialOrd + std::fmt::Display>(v: T, lo: T, hi: T, what: &str) -> Result<()> {
    if v < lo || v > hi {
        bail!("{what}: erlaubt sind Werte von {lo} bis {hi}");
    }
    Ok(())
}

fn addr(s: &str, what: &str, allow_empty: bool) -> Result<()> {
    if s.trim().is_empty() && allow_empty {
        return Ok(());
    }
    s.trim()
        .parse::<SocketAddr>()
        .map(|_| ())
        .map_err(|_| anyhow!("{what}: erwartet wird Adresse:Port, z. B. 0.0.0.0:8080"))
}

/// Prüft PEM-Text auf Zertifikate (Zahl der gefundenen Zertifikate).
pub fn count_pem_certs(pem: &str) -> Result<usize> {
    let mut n = 0;
    for p in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()) {
        let p = p.map_err(|e| anyhow!("PEM nicht lesbar: {e}"))?;
        if p.label != "CERTIFICATE" {
            bail!(
                "Im PEM-Text stehen nur Zertifikate (BEGIN CERTIFICATE) erlaubt, gefunden: {}",
                p.label
            );
        }
        p.parse_x509()
            .map_err(|e| anyhow!("Zertifikat nicht lesbar: {e}"))?;
        n += 1;
    }
    Ok(n)
}

impl Settings {
    /// Prüft und bereinigt. Gibt den bereinigten Satz zurück.
    pub fn validated(mut self) -> Result<Self> {
        addr(&self.cache_listen, "Cache-Adresse", false)?;
        addr(
            &self.cache_tls_listen,
            "HTTPS-Adresse des Cache-Servers",
            true,
        )?;
        addr(&self.admin_listen, "Adresse des Web-Interfaces", false)?;
        self.cache_listen = self.cache_listen.trim().into();
        self.cache_tls_listen = self.cache_tls_listen.trim().into();
        self.admin_listen = self.admin_listen.trim().into();
        if !self.cache_tls_listen.is_empty() && self.cache_tls_listen == self.cache_listen {
            bail!("HTTP- und HTTPS-Port des Cache-Servers müssen verschieden sein");
        }
        if self.cache_listen == self.admin_listen {
            bail!("Cache-Server und Web-Interface brauchen verschiedene Adressen");
        }
        self.cache_dir = self.cache_dir.trim().into();
        if self.cache_dir.len() > 500 || self.cache_dir.contains('\0') {
            bail!("Cache-Verzeichnis: ungültiger Pfad");
        }
        range(self.max_size_mb, 100, 1 << 30, "Maximale Cachegröße (MiB)")?;
        range(self.slice_kb, 64, 16_384, "Slice-Größe (KiB)")?;
        range(self.max_age_days, 1, 3650, "Maximales Alter (Tage)")?;
        self.allow_hosts = clean_hosts(&self.allow_hosts, "Erlaubte Hosts")?;
        self.bypass_hosts = clean_hosts(&self.bypass_hosts, "Durchgereichte Hosts")?;
        if !matches!(self.upstream_scheme.as_str(), "http" | "https") {
            bail!("Protokoll zum Ursprungsserver: http oder https");
        }
        range(
            self.upstream_concurrency,
            1,
            4096,
            "Gleichzeitige Upstream-Anfragen",
        )?;
        range(self.max_connections, 100, 100_000, "Maximale Verbindungen")?;
        range(
            self.max_connections_per_ip,
            0,
            100_000,
            "Verbindungen je Client-Adresse",
        )?;
        range(
            self.client_write_timeout_secs,
            0,
            3600,
            "Zeitlimit beim Senden an Clients (Sekunden)",
        )?;
        range(self.sweep_secs, 10, 86_400, "Aufräum-Intervall (Sekunden)")?;
        range(
            self.evict_grace_secs,
            0,
            86_400,
            "Schonfrist der Verdrängung (Sekunden)",
        )?;
        if !REQUEST_LOG_MODES.contains(&self.request_log.as_str()) {
            bail!(
                "Anfrageprotokoll: erlaubt sind {}",
                REQUEST_LOG_MODES.join(", ")
            );
        }
        range(
            self.retain_requests_days,
            1,
            365,
            "Aufbewahrung Anfrageprotokoll (Tage)",
        )?;
        range(
            self.retain_minute_days,
            1,
            3650,
            "Aufbewahrung Minutenwerte (Tage)",
        )?;
        range(
            self.retain_detail_days,
            1,
            3650,
            "Aufbewahrung Client-/Host-Statistik (Tage)",
        )?;
        range(
            self.retain_log_days,
            1,
            3650,
            "Aufbewahrung Ereignisprotokoll (Tage)",
        )?;
        self.update_repo = crate::update::normalize_repo(&self.update_repo)?;
        range(self.update_check_hours, 0, 720, "Update-Prüfung (Stunden)")?;
        if self.update_ca_pem.len() > 64 * 1024 {
            bail!("Zusätzliche Zertifizierungsstellen: höchstens 64 KiB");
        }
        self.update_ca_pem = self.update_ca_pem.trim().to_string();
        if !self.update_ca_pem.is_empty() {
            self.update_ca_pem.push('\n');
            if count_pem_certs(&self.update_ca_pem)? == 0 {
                bail!("Zusätzliche Zertifizierungsstellen: kein Zertifikat gefunden");
            }
        }
        self.update_pubkey_pem = self.update_pubkey_pem.trim().to_string();
        if !self.update_pubkey_pem.is_empty() {
            if self.update_pubkey_pem.len() > 4096 {
                bail!("Signaturschlüssel: höchstens 4 KiB");
            }
            crate::update::parse_pubkey(&self.update_pubkey_pem)
                .map_err(|e| anyhow!("Signaturschlüssel: {e}"))?;
            self.update_pubkey_pem.push('\n');
        }
        // HTTPS-Zertifikat
        self.tls_source = self.tls_source.trim().to_ascii_lowercase();
        self.tls_cert_file = self.tls_cert_file.trim().to_string();
        self.tls_key_file = self.tls_key_file.trim().to_string();
        self.tls_store_match = self.tls_store_match.trim().to_string();
        match self.tls_source.as_str() {
            "dashboard" => {}
            "files" => {
                for (v, what) in [
                    (&self.tls_cert_file, "Zertifikatsdatei"),
                    (&self.tls_key_file, "Schlüsseldatei"),
                ] {
                    if v.len() > 500 || v.chars().any(char::is_control) {
                        bail!("{what}: ungültiger Pfad");
                    }
                    if !v.is_empty() && !std::path::Path::new(v).is_absolute() {
                        bail!("{what}: bitte den vollständigen Pfad angeben (z. B. /etc/ssl/wincache/cert.pem)");
                    }
                }
                if self.tls_cert_file.is_empty() {
                    bail!("Zertifikatsdatei: bitte den Pfad der PEM-Datei angeben");
                }
            }
            "store" => {
                if !cfg!(windows) {
                    bail!("Der Zertifikatsspeicher steht nur unter Windows zur Verfügung");
                }
                if self.tls_store_match.is_empty() {
                    bail!("Zertifikatsspeicher: bitte Fingerabdruck oder Namen des Zertifikats angeben");
                }
                if self.tls_store_match.len() > 200
                    || self.tls_store_match.chars().any(char::is_control)
                {
                    bail!("Zertifikatsspeicher: ungültige Angabe");
                }
            }
            _ => bail!("Zertifikatsquelle: dashboard, files oder store"),
        }
        // Anmeldung
        self.login_domain = self.login_domain.trim().to_ascii_lowercase();
        self.login_server = self.login_server.trim().to_string();
        for (v, what) in [
            (&self.login_domain, "Domäne"),
            (&self.login_server, "Domänencontroller"),
        ] {
            if !v.is_empty() && !valid_hostname(v) {
                bail!("{what}: ungültiger Name");
            }
        }
        self.login_connection = self.login_connection.trim().to_ascii_lowercase();
        if !matches!(self.login_connection.as_str(), "signiert" | "ldaps") {
            bail!("Verbindungsart der Anmeldung: signiert oder ldaps");
        }
        self.login_admins = clean_list(&self.login_admins, "Administratoren", 100)?;
        self.login_viewers = clean_list(&self.login_viewers, "Lesende Gruppen", 100)?;
        range(
            self.login_idle_minutes,
            5,
            1440,
            "Leerlauf bis zur Abmeldung (Minuten)",
        )?;
        range(
            self.login_max_hours,
            1,
            168,
            "Höchstdauer einer Sitzung (Stunden)",
        )?;
        Ok(self)
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_size_mb * 1024 * 1024
    }

    pub fn slice_bytes(&self) -> u64 {
        self.slice_kb.max(64) * 1024
    }

    pub fn login_configured(&self) -> bool {
        !self.login_domain.is_empty() || !self.login_server.is_empty()
    }
}

/// Unveränderlicher Stand aller Einstellungen samt Geheimnissen und vorberechneten Listen.
pub struct Snapshot {
    pub s: Settings,
    pub update_token: Option<String>,
    /// Kann Zugangsdaten enthalten
    pub update_proxy: String,
    pub allowed: Vec<String>,
    pub bypass: Vec<String>,
    pub rev: u64,
}

impl Snapshot {
    fn build(s: Settings, update_token: Option<String>, update_proxy: String, rev: u64) -> Self {
        let allowed = DEFAULT_ALLOWED
            .iter()
            .map(std::string::ToString::to_string)
            .chain(s.allow_hosts.iter().cloned())
            .collect();
        let bypass = DEFAULT_BYPASS
            .iter()
            .map(std::string::ToString::to_string)
            .chain(s.bypass_hosts.iter().cloned())
            .collect();
        Self {
            s,
            update_token,
            update_proxy,
            allowed,
            bypass,
            rev,
        }
    }

    pub fn is_allowed(&self, host: &str) -> bool {
        self.allowed.iter().any(|s| host_matches(host, s))
    }

    pub fn is_bypass(&self, host: &str) -> bool {
        self.bypass.iter().any(|s| host_matches(host, s))
    }
}

pub struct Hub {
    db: Db,
    vault: Arc<Vault>,
    cur: RwLock<Arc<Snapshot>>,
    tx: watch::Sender<u64>,
    write_lock: tokio::sync::Mutex<()>,
}

pub const SECRET_UPDATE_TOKEN: &str = "update_token";
pub const SECRET_UPDATE_PROXY: &str = "update_proxy";
pub const SECRET_TLS_KEY: &str = "tls_key";

impl Hub {
    pub async fn load(db: Db, vault: Arc<Vault>) -> Result<Arc<Self>> {
        let snap = Self::read(&db, &vault, 1).await?;
        let (tx, _) = watch::channel(1);
        Ok(Arc::new(Self {
            db,
            vault,
            cur: RwLock::new(Arc::new(snap)),
            tx,
            write_lock: tokio::sync::Mutex::new(()),
        }))
    }

    async fn read(db: &Db, vault: &Vault, rev: u64) -> Result<Snapshot> {
        let c = db.get().await.map_err(|e| anyhow!("Datenbank: {e}"))?;
        let rows = c
            .query("SELECT key, value FROM settings", &[])
            .await
            .map_err(|e| anyhow!("Einstellungen lesen: {}", db_error_text(&e)))?;
        let mut m = Map::new();
        for r in rows {
            m.insert(r.get::<_, String>(0), r.get::<_, Value>(1));
        }
        let s: Settings = match serde_json::from_value(Value::Object(m.clone())) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("Gespeicherte Einstellungen teilweise unlesbar ({e}) – unlesbare Werte werden durch Standardwerte ersetzt");
                // Einzeln prüfen: nur gültige Schlüssel übernehmen
                let mut ok = Map::new();
                let defaults = serde_json::to_value(Settings::default())?;
                for (k, v) in m {
                    let mut probe = defaults.as_object().cloned().unwrap_or_default();
                    probe.insert(k.clone(), v.clone());
                    if serde_json::from_value::<Settings>(Value::Object(probe)).is_ok() {
                        ok.insert(k, v);
                    }
                }
                serde_json::from_value(Value::Object(ok)).unwrap_or_default()
            }
        };
        let s = match s.clone().validated() {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("Gespeicherte Einstellungen ungültig ({e:#}) – es gelten Standardwerte für die Bereiche mit Fehlern");
                // Ungültig gespeicherte Werte (z. B. von Hand in der Datenbank geändert) dürfen den Start nicht verhindern
                Settings::default()
            }
        };
        let get_secret = |name: &'static str| {
            let c = &c;
            async move {
                let row = c
                    .query_opt("SELECT data FROM secrets WHERE name = $1", &[&name])
                    .await
                    .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
                Ok::<_, anyhow::Error>(row.map(|r| r.get::<_, Vec<u8>>(0)))
            }
        };
        let token = match get_secret(SECRET_UPDATE_TOKEN).await? {
            Some(d) => match vault.open_sealed(&d) {
                Ok(t) => Some(String::from_utf8_lossy(&t).into_owned()).filter(|t| !t.is_empty()),
                Err(e) => {
                    tracing::warn!("GitHub-Token nicht lesbar: {e:#}");
                    None
                }
            },
            None => None,
        };
        let proxy = match get_secret(SECRET_UPDATE_PROXY).await? {
            Some(d) => match vault.open_sealed(&d) {
                Ok(t) => String::from_utf8_lossy(&t).into_owned(),
                Err(e) => {
                    tracing::warn!("Proxy-Einstellung nicht lesbar: {e:#}");
                    String::new()
                }
            },
            None => String::new(),
        };
        Ok(Snapshot::build(s, token, proxy, rev))
    }

    pub fn get(&self) -> Arc<Snapshot> {
        self.cur.read().unwrap().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.tx.subscribe()
    }

    fn publish(&self, snap: Snapshot) {
        let rev = snap.rev;
        *self.cur.write().unwrap() = Arc::new(snap);
        self.tx.send_replace(rev);
    }

    /// Wie die Einstellungen nach `patch` aussähen (geprüft, aber nicht gespeichert). Geheimnisse bleiben außen vor.
    pub fn preview(&self, patch: &Map<String, Value>) -> Result<Settings> {
        let mut cur = serde_json::to_value(&self.get().s)?
            .as_object()
            .cloned()
            .unwrap_or_default();
        for (k, v) in patch {
            if k == SECRET_UPDATE_TOKEN || k == SECRET_UPDATE_PROXY {
                continue;
            }
            if !cur.contains_key(k) {
                bail!("Unbekannte Einstellung „{k}“");
            }
            cur.insert(k.clone(), v.clone());
        }
        serde_json::from_value::<Settings>(Value::Object(cur))
            .map_err(|e| anyhow!("Ungültiger Wert: {e}"))?
            .validated()
    }

    /// Einstellungen ändern. `patch` enthält nur die geänderten Schlüssel; die Geheimnisse `update_token` und
    /// `update_proxy` werden getrennt gespeichert. Gibt die Namen der tatsächlich geänderten Einstellungen zurück.
    pub async fn patch(&self, patch: Map<String, Value>, actor: &str) -> Result<Vec<String>> {
        let _g = self.write_lock.lock().await;
        let old = self.get();

        let mut patch = patch;
        let new_token = match patch.remove(SECRET_UPDATE_TOKEN) {
            Some(Value::String(t)) => Some(t.trim().to_string()),
            Some(Value::Null) | None => None,
            Some(_) => bail!("update_token: Text erwartet"),
        };
        let new_proxy = match patch.remove(SECRET_UPDATE_PROXY) {
            Some(Value::String(t)) => Some(crate::update::normalize_proxy(&t)?),
            Some(Value::Null) | None => None,
            Some(_) => bail!("update_proxy: Text erwartet"),
        };
        if let Some(t) = &new_token {
            crate::update::validate_token(t)?;
        }

        let mut cur = serde_json::to_value(&old.s)?
            .as_object()
            .cloned()
            .unwrap_or_default();
        let before = cur.clone();
        for (k, v) in patch {
            if !before.contains_key(&k) {
                bail!("Unbekannte Einstellung „{k}“");
            }
            cur.insert(k, v);
        }
        let merged: Settings = serde_json::from_value(Value::Object(cur))
            .map_err(|e| anyhow!("Ungültiger Wert: {e}"))?;
        let merged = merged.validated()?;
        let after = serde_json::to_value(&merged)?
            .as_object()
            .cloned()
            .unwrap_or_default();

        let mut changed: Vec<String> = after
            .iter()
            .filter(|(k, v)| before.get(*k) != Some(*v))
            .map(|(k, _)| k.clone())
            .collect();
        let token_changed = new_token.as_ref().is_some_and(|t| {
            Some(t.as_str()).filter(|t| !t.is_empty()) != old.update_token.as_deref()
        });
        let proxy_changed = new_proxy.as_ref().is_some_and(|p| *p != old.update_proxy);
        if token_changed {
            changed.push("update_token".into());
        }
        if proxy_changed {
            changed.push("update_proxy".into());
        }
        if changed.is_empty() {
            return Ok(changed);
        }

        let mut c = self
            .db
            .get()
            .await
            .map_err(|e| anyhow!("Datenbank nicht erreichbar: {e}"))?;
        let tx = c
            .transaction()
            .await
            .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        for k in &changed {
            if let Some(v) = after.get(k) {
                tx.execute(
                    "INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, $3)
                     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now(), updated_by = EXCLUDED.updated_by",
                    &[k, v, &actor],
                )
                .await
                .map_err(|e| anyhow!("Speichern: {}", db_error_text(&e)))?;
            }
        }
        for (name, value, did) in [
            (SECRET_UPDATE_TOKEN, new_token.as_deref(), token_changed),
            (SECRET_UPDATE_PROXY, new_proxy.as_deref(), proxy_changed),
        ] {
            if !did {
                continue;
            }
            match value {
                Some(v) if !v.is_empty() => {
                    let sealed = self.vault.seal(v.as_bytes())?;
                    tx.execute(
                        "INSERT INTO secrets (name, data) VALUES ($1, $2)
                         ON CONFLICT (name) DO UPDATE SET data = EXCLUDED.data, updated_at = now()",
                        &[&name, &sealed],
                    )
                    .await
                    .map_err(|e| anyhow!("Speichern: {}", db_error_text(&e)))?;
                }
                _ => {
                    tx.execute("DELETE FROM secrets WHERE name = $1", &[&name])
                        .await
                        .map_err(|e| anyhow!("Speichern: {}", db_error_text(&e)))?;
                }
            }
        }
        tx.commit()
            .await
            .map_err(|e| anyhow!("Speichern: {}", db_error_text(&e)))?;

        let snap = Snapshot::build(
            merged,
            if token_changed {
                new_token.filter(|t| !t.is_empty())
            } else {
                old.update_token.clone()
            },
            if proxy_changed {
                new_proxy.unwrap_or_default()
            } else {
                old.update_proxy.clone()
            },
            old.rev + 1,
        );
        self.publish(snap);
        Ok(changed)
    }

    /// Geheimnis lesen/schreiben (TLS-Schlüssel)
    pub async fn secret_get(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let c = self.db.get().await.map_err(|e| anyhow!("Datenbank: {e}"))?;
        let row = c
            .query_opt("SELECT data FROM secrets WHERE name = $1", &[&name])
            .await
            .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        row.map(|r| self.vault.open_sealed(&r.get::<_, Vec<u8>>(0)))
            .transpose()
    }

    pub async fn secret_put(&self, name: &str, value: Option<&[u8]>) -> Result<()> {
        let c = self.db.get().await.map_err(|e| anyhow!("Datenbank: {e}"))?;
        match value {
            Some(v) => {
                let sealed = self.vault.seal(v)?;
                c.execute(
                    "INSERT INTO secrets (name, data) VALUES ($1, $2)
                     ON CONFLICT (name) DO UPDATE SET data = EXCLUDED.data, updated_at = now()",
                    &[&name, &sealed],
                )
                .await
            }
            None => {
                c.execute("DELETE FROM secrets WHERE name = $1", &[&name])
                    .await
            }
        }
        .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        Ok(())
    }

    /// Nach einer Änderung außerhalb dieses Prozesses (z. B. Zertifikat) die Beobachter wecken.
    pub fn poke(&self) {
        let rev = self.get().rev;
        self.tx.send_replace(rev + 1_000_000_000);
    }

    /// Notausgang `--reset-login`: Anmeldeeinstellungen löschen (danach gilt wieder der Einrichtungsmodus).
    pub async fn reset_login(db: &Db) -> Result<u64> {
        let c = db.get().await.map_err(|e| anyhow!("Datenbank: {e}"))?;
        let n = c
            .execute("DELETE FROM settings WHERE key LIKE 'login\\_%'", &[])
            .await
            .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let s = Settings::default().validated().unwrap();
        assert_eq!(s.slice_kb, 1024);
        assert_eq!(s.admin_listen, "0.0.0.0:8080");
    }

    #[test]
    fn validation_rejects_nonsense() {
        let d = Settings::default();
        let bad = |f: &dyn Fn(&mut Settings)| {
            let mut s = d.clone();
            f(&mut s);
            assert!(s.validated().is_err());
        };
        bad(&|s| s.cache_listen = "kein-port".into());
        bad(&|s| s.slice_kb = 1);
        bad(&|s| s.max_size_mb = 1);
        bad(&|s| s.upstream_scheme = "ftp".into());
        bad(&|s| s.request_log = "alles".into());
        bad(&|s| s.allow_hosts = vec!["a b".into()]);
        bad(&|s| s.update_repo = "kein-repo".into());
        bad(&|s| s.admin_listen = s.cache_listen.clone());
        bad(&|s| s.login_connection = "klartext".into());
        bad(&|s| s.update_ca_pem = "kein pem".into());
        bad(&|s| s.update_pubkey_pem = "kein pem".into());
    }

    #[test]
    fn lists_are_normalized() {
        let s = Settings {
            allow_hosts: vec!["  *.Example.COM ".into(), "example.com".into(), "".into()],
            login_admins: vec!["DOM\\admin".into(), "dom\\ADMIN".into()],
            ..Settings::default()
        };
        let s = s.validated().unwrap();
        assert_eq!(s.allow_hosts, vec!["example.com"]);
        assert_eq!(s.login_admins.len(), 1);
    }

    #[test]
    fn snapshot_host_lists() {
        let s = Settings {
            allow_hosts: vec!["example.com".into()],
            ..Settings::default()
        };
        let snap = Snapshot::build(s, None, String::new(), 1);
        assert!(snap.is_allowed("dl.delivery.mp.microsoft.com"));
        assert!(snap.is_allowed("a.example.com"));
        assert!(!snap.is_allowed("evil.com"));
        assert!(!snap.is_allowed("notexample.com"));
        assert!(snap.is_bypass("ctldl.windowsupdate.com"));
    }
}

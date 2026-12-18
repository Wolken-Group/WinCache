//! HTTPS: Zertifikatsverwaltung für das Web-Interface und den optionalen HTTPS-Port des Cache-Servers.
//!
//! Das Zertifikat (Kette) liegt in der Datenbank, der private Schlüssel verschlüsselt in `secrets`. Es lässt sich im
//! Web-Interface hochladen (PEM oder PFX), erzeugen (selbstsigniert) und löschen; Änderungen gelten sofort ohne Neustart,
//! weil die TLS-Konfiguration das Zertifikat bei jedem Verbindungsaufbau aus dem Speicher holt.

use crate::{
    db::{db_error_text, Db},
    settings::{Hub, Settings, SECRET_TLS_KEY},
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rustls::{
    pki_types::{
        pem::PemObject, CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer,
        PrivateSec1KeyDer,
    },
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    net::IpAddr,
    sync::{Arc, RwLock},
    time::{Duration, UNIX_EPOCH},
};
use tokio_rustls::TlsAcceptor;

#[derive(Serialize, Clone, Debug)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub names: Vec<String>,
    pub fingerprint: String,
    pub source: String,
    pub self_signed: bool,
    pub chain_len: usize,
    pub expired: bool,
}

/// Zertifikatskette (Blatt zuerst) und privater Schlüssel
pub struct Loaded {
    pub chain: Vec<Vec<u8>>,
    /// 8 = PKCS#8, 1 = PKCS#1 (RSA), 5 = SEC1 (EC)
    pub key_tag: u8,
    pub key_der: Vec<u8>,
}

#[derive(Debug)]
struct Resolver {
    cur: RwLock<Option<Arc<CertifiedKey>>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.cur.read().unwrap().clone()
    }
}

/// Geprüftes, einsatzbereites Zertifikat samt Schlüssel
#[derive(Clone)]
pub struct Prepared {
    key: Arc<CertifiedKey>,
    pub info: CertInfo,
    /// Erkennt Änderungen der Quelle (Dateistempel bzw. Fingerabdruck); leer beim Zertifikat aus dem Web-Interface
    stamp: String,
    pub warnings: Vec<String>,
}

/// Zustand der aktiven Quelle für die Anzeige
#[derive(Serialize, Clone, Debug, Default)]
pub struct TlsStatus {
    /// Quelle des aktiven Zertifikats: dashboard, files oder store
    pub source: String,
    /// Letzter Fehler beim (Neu-)Laden; das zuletzt geladene Zertifikat bleibt dabei in Betrieb
    pub error: Option<String>,
    pub warnings: Vec<String>,
}

pub struct TlsState {
    resolver: Arc<Resolver>,
    info: RwLock<Option<CertInfo>>,
    acceptor: TlsAcceptor,
    /// Im Web-Interface hochgeladenes oder erzeugtes Zertifikat (liegt in der Datenbank)
    dashboard: RwLock<Option<Prepared>>,
    status: RwLock<TlsStatus>,
    stamp: RwLock<String>,
}

impl TlsState {
    pub fn new() -> Arc<Self> {
        let resolver = Arc::new(Resolver {
            cur: RwLock::new(None),
        });
        let mut cfg = rustls::ServerConfig::builder_with_provider(crate::db::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("TLS-Versionen")
            .with_no_client_auth()
            .with_cert_resolver(resolver.clone());
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(Self {
            resolver,
            info: RwLock::new(None),
            acceptor: TlsAcceptor::from(Arc::new(cfg)),
            dashboard: RwLock::new(None),
            status: RwLock::new(TlsStatus {
                source: "dashboard".into(),
                ..TlsStatus::default()
            }),
            stamp: RwLock::new(String::new()),
        })
    }

    pub fn has_cert(&self) -> bool {
        self.resolver.cur.read().unwrap().is_some()
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }

    /// Das gerade verwendete Zertifikat
    pub fn info(&self) -> Option<CertInfo> {
        self.info.read().unwrap().clone()
    }

    /// Das im Web-Interface hinterlegte Zertifikat (auch wenn eine andere Quelle aktiv ist)
    pub fn dashboard_info(&self) -> Option<CertInfo> {
        self.dashboard
            .read()
            .unwrap()
            .as_ref()
            .map(|p| p.info.clone())
    }

    pub fn status(&self) -> TlsStatus {
        self.status.read().unwrap().clone()
    }

    /// Dieses Zertifikat ab sofort verwenden (`None` = keines).
    fn activate(&self, source: &str, p: Option<Prepared>) {
        let (key, info, stamp, warnings) = match p {
            Some(p) => (Some(p.key), Some(p.info), p.stamp, p.warnings),
            None => (None, None, String::new(), Vec::new()),
        };
        *self.resolver.cur.write().unwrap() = key;
        *self.info.write().unwrap() = info;
        *self.stamp.write().unwrap() = stamp;
        *self.status.write().unwrap() = TlsStatus {
            source: source.to_string(),
            error: None,
            warnings,
        };
    }

    fn set_error(&self, e: Option<String>) {
        self.status.write().unwrap().error = e;
    }

    /// Zertifikat laut Einstellungen vorbereiten, ohne es in Betrieb zu nehmen. `Ok(None)` = Quelle „Web-Interface“
    /// ohne hinterlegtes Zertifikat.
    pub async fn prepare(&self, s: &Settings) -> Result<Option<Prepared>> {
        if s.tls_source == "dashboard" {
            return Ok(self.dashboard.read().unwrap().clone());
        }
        let s = s.clone();
        tokio::task::spawn_blocking(move || prepare_external(&s))
            .await
            .map_err(|e| anyhow!("{e}"))?
            .map(Some)
    }

    /// Nach einer Änderung der Einstellungen: vorbereitetes Zertifikat verwenden.
    pub fn use_prepared(&self, s: &Settings, p: Option<Prepared>) {
        self.activate(&s.tls_source, p);
    }

    /// Beim Start: Zertifikat der eingestellten Quelle laden. Fehler werden gemerkt und angezeigt.
    pub async fn apply_settings(&self, s: &Settings) -> Result<()> {
        match self.prepare(s).await {
            Ok(p) => {
                self.activate(&s.tls_source, p);
                Ok(())
            }
            Err(e) => {
                self.activate(&s.tls_source, None);
                self.set_error(Some(format!("{e:#}")));
                Err(e)
            }
        }
    }

    /// Regelmäßig aufgerufen: Hat sich die Datei oder das Zertifikat im Speicher geändert (Erneuerung), wird das neue
    /// Zertifikat ohne Neustart übernommen. Bei Fehlern bleibt das bisherige in Betrieb. Gibt zurück, ob sich
    /// geändert hat, ob überhaupt ein Zertifikat vorhanden ist.
    pub async fn refresh(&self, s: &Settings) -> bool {
        if s.tls_source == "dashboard" {
            return false;
        }
        let had = self.has_cert();
        match self.prepare(s).await {
            Ok(Some(p)) => {
                let same =
                    self.status().source == s.tls_source && *self.stamp.read().unwrap() == p.stamp;
                if same {
                    if self.status().error.is_some() {
                        self.set_error(None);
                    }
                } else {
                    tracing::info!(
                        "HTTPS-Zertifikat neu geladen: „{}“, gültig bis {}",
                        p.info.subject,
                        p.info.not_after
                    );
                    self.activate(&s.tls_source, Some(p));
                }
            }
            Ok(None) => {}
            Err(e) => {
                let msg = format!("{e:#}");
                if self.status().error.as_deref() != Some(&msg) {
                    tracing::warn!("HTTPS-Zertifikat kann nicht geladen werden: {msg}");
                    self.set_error(Some(msg));
                }
            }
        }
        had != self.has_cert()
    }

    /// Im Web-Interface hinterlegtes Zertifikat aus der Datenbank laden (beim Start).
    pub async fn load(&self, hub: &Hub, db: &Db) -> Result<()> {
        let r = self.load_dashboard(hub, db).await;
        let s = hub.get().s.clone();
        if let Err(e) = self.apply_settings(&s).await {
            tracing::warn!("HTTPS-Zertifikat der eingestellten Quelle nicht verwendbar: {e:#}");
        }
        r
    }

    async fn load_dashboard(&self, hub: &Hub, db: &Db) -> Result<()> {
        let c = db.get().await.map_err(|e| anyhow!("Datenbank: {e}"))?;
        let row = c
            .query_opt(
                "SELECT chain_pem, source FROM tls_certificate WHERE id = 1",
                &[],
            )
            .await
            .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        let Some(row) = row else {
            *self.dashboard.write().unwrap() = None;
            return Ok(());
        };
        let pem: String = row.get(0);
        let source: String = row.get(1);
        let Some(secret) = hub.secret_get(SECRET_TLS_KEY).await? else {
            bail!("Zum gespeicherten Zertifikat fehlt der private Schlüssel");
        };
        let (tag, der) = secret
            .split_first()
            .ok_or_else(|| anyhow!("Schlüssel beschädigt"))?;
        let chain: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .map(|c| c.map(|c| c.as_ref().to_vec()))
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| anyhow!("Zertifikat nicht lesbar: {e}"))?;
        let loaded = Loaded {
            chain,
            key_tag: *tag,
            key_der: der.to_vec(),
        };
        let (ck, info) = build(&loaded, &source)?;
        *self.dashboard.write().unwrap() = Some(Prepared {
            key: ck,
            info,
            stamp: String::new(),
            warnings: Vec::new(),
        });
        Ok(())
    }

    /// Prüfen, in der Datenbank speichern und (bei Quelle „Web-Interface“) sofort verwenden.
    pub async fn install(
        &self,
        hub: &Hub,
        db: &Db,
        loaded: Loaded,
        source: &str,
    ) -> Result<CertInfo> {
        let (ck, info) = build(&loaded, source)?;
        let pem = chain_to_pem(&loaded.chain);
        let mut key = vec![loaded.key_tag];
        key.extend_from_slice(&loaded.key_der);
        hub.secret_put(SECRET_TLS_KEY, Some(&key)).await?;
        let c = db.get().await.map_err(|e| anyhow!("Datenbank: {e}"))?;
        let st = |t: i64| UNIX_EPOCH + Duration::from_secs(t.max(0) as u64);
        c.execute(
            "INSERT INTO tls_certificate (id, chain_pem, source, subject, issuer, not_before, not_after, fingerprint, names)
             VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (id) DO UPDATE SET chain_pem = EXCLUDED.chain_pem, source = EXCLUDED.source,
               subject = EXCLUDED.subject, issuer = EXCLUDED.issuer, not_before = EXCLUDED.not_before,
               not_after = EXCLUDED.not_after, fingerprint = EXCLUDED.fingerprint, names = EXCLUDED.names, updated_at = now()",
            &[
                &pem,
                &source,
                &info.subject,
                &info.issuer,
                &st(info.not_before),
                &st(info.not_after),
                &info.fingerprint,
                &info.names,
            ],
        )
        .await
        .map_err(|e| anyhow!("Speichern: {}", db_error_text(&e)))?;
        let prepared = Prepared {
            key: ck,
            info: info.clone(),
            stamp: String::new(),
            warnings: Vec::new(),
        };
        *self.dashboard.write().unwrap() = Some(prepared.clone());
        if hub.get().s.tls_source == "dashboard" {
            self.activate("dashboard", Some(prepared));
        }
        hub.poke();
        Ok(info)
    }

    pub async fn remove(&self, hub: &Hub, db: &Db) -> Result<()> {
        let c = db.get().await.map_err(|e| anyhow!("Datenbank: {e}"))?;
        c.execute("DELETE FROM tls_certificate WHERE id = 1", &[])
            .await
            .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        hub.secret_put(SECRET_TLS_KEY, None).await?;
        *self.dashboard.write().unwrap() = None;
        if hub.get().s.tls_source == "dashboard" {
            self.activate("dashboard", None);
        }
        hub.poke();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Zertifikat aus Dateien
// ---------------------------------------------------------------------------

/// Größte zulässige PEM-Datei
const MAX_PEM_FILE: u64 = 256 * 1024;

fn io_message(path: &str, what: &str, e: &std::io::Error) -> anyhow::Error {
    use std::io::ErrorKind::{NotFound, PermissionDenied};
    match e.kind() {
        NotFound => anyhow!("{what} „{path}“ wurde nicht gefunden"),
        PermissionDenied => anyhow!(
            "{what} „{path}“ darf vom WinCache-Dienstkonto nicht gelesen werden (Dateirechte bzw. Berechtigungen prüfen)"
        ),
        _ => anyhow!("{what} „{path}“ ist nicht lesbar: {e}"),
    }
}

/// PEM-Datei lesen. Gibt Inhalt, Stempel (Änderungszeit und Größe) und Warnungen zurück. Für Dateien mit privatem
/// Schlüssel gilt unter Unix: für „Andere“ zugängliche Dateien werden abgelehnt.
fn read_pem_file(path: &str, what: &str, secret: bool) -> Result<(Vec<u8>, String, Vec<String>)> {
    use std::io::Read;
    // Verzeichnisse lassen sich unter Windows nicht wie Dateien öffnen: zuerst die Art prüfen.
    if std::fs::metadata(path).is_ok_and(|m| !m.is_file()) {
        bail!("{what} „{path}“ ist keine Datei");
    }
    let mut f = std::fs::File::open(path).map_err(|e| io_message(path, what, &e))?;
    let meta = f.metadata().map_err(|e| io_message(path, what, &e))?;
    if !meta.is_file() {
        bail!("{what} „{path}“ ist keine Datei");
    }
    if meta.len() > MAX_PEM_FILE {
        bail!("{what} „{path}“ ist zu groß (höchstens 256 KiB)");
    }
    let mut warnings = Vec::new();
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            bail!(
                "{what} „{path}“ ist für alle Benutzer des Rechners zugänglich (Rechte {mode:o}). Bitte die Rechte einschränken, z. B. chmod 640 und Gruppe des WinCache-Kontos"
            );
        }
        if mode & 0o020 != 0 {
            warnings.push(format!(
                "{what} „{path}“ ist für die Gruppe schreibbar (Rechte {mode:o}); empfohlen: 640 oder 600"
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (secret, &mut warnings);
    let mut data = Vec::with_capacity(meta.len() as usize);
    f.by_ref()
        .take(MAX_PEM_FILE + 1)
        .read_to_end(&mut data)
        .map_err(|e| io_message(path, what, &e))?;
    let stamp = format!(
        "{}:{}",
        meta.modified()
            .ok()
            .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos()),
        meta.len()
    );
    Ok((data, stamp, warnings))
}

fn prepare_files(cert_path: &str, key_path: &str) -> Result<Prepared> {
    let separate_key = !key_path.is_empty() && key_path != cert_path;
    // Steht der Schlüssel in der Zertifikatsdatei, gilt für diese Datei die strenge Rechteprüfung.
    let (cert, stamp1, mut warnings) = read_pem_file(cert_path, "Zertifikatsdatei", !separate_key)?;
    let key = if separate_key {
        let (k, stamp2, w) = read_pem_file(key_path, "Schlüsseldatei", true)?;
        warnings.extend(w);
        Some((k, stamp2))
    } else {
        None
    };
    let loaded = parse_pem(&cert, key.as_ref().map(|(k, _)| k.as_slice()))?;
    let (ck, info) = build(&loaded, "PEM-Datei")?;
    let stamp = format!(
        "{stamp1}|{}",
        key.as_ref().map(|(_, s)| s.as_str()).unwrap_or("")
    );
    Ok(Prepared {
        key: ck,
        info,
        stamp,
        warnings,
    })
}

// ---------------------------------------------------------------------------
// Zertifikat aus dem Windows-Zertifikatsspeicher
// ---------------------------------------------------------------------------

struct CertMeta {
    subject: String,
    issuer: String,
    cn: String,
    dns: Vec<String>,
    ski: Option<Vec<u8>>,
    aki: Option<Vec<u8>>,
    not_before: i64,
    not_after: i64,
}

fn cert_meta(der: &[u8]) -> Option<CertMeta> {
    use x509_parser::extensions::{GeneralName, ParsedExtension};
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    let mut dns = Vec::new();
    let (mut ski, mut aki) = (None, None);
    for e in c.extensions() {
        match e.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for g in &san.general_names {
                    if let GeneralName::DNSName(d) = g {
                        dns.push(d.to_ascii_lowercase());
                    }
                }
            }
            ParsedExtension::SubjectKeyIdentifier(k) => ski = Some(k.0.to_vec()),
            ParsedExtension::AuthorityKeyIdentifier(a) => {
                aki = a.key_identifier.as_ref().map(|k| k.0.to_vec());
            }
            _ => {}
        }
    }
    let cn = c
        .subject()
        .iter_common_name()
        .next()
        .and_then(|c| c.as_str().ok())
        .unwrap_or("")
        .to_string();
    Some(CertMeta {
        subject: c.subject().to_string(),
        issuer: c.issuer().to_string(),
        cn,
        dns,
        ski,
        aki,
        not_before: c.validity().not_before.timestamp(),
        not_after: c.validity().not_after.timestamp(),
    })
}

fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Zertifikat nach Fingerabdruck (SHA-1 oder SHA-256, mit oder ohne Trennzeichen) oder Namen auswählen. Bei einem
/// Namen (Common Name, DNS-Name oder Teil des Inhabers) gewinnt unter den gültigen Zertifikaten das mit dem
/// spätesten Ablaufdatum; so wird eine erneuerte Ausgabe automatisch bevorzugt.
pub fn pick_store_cert(certs: &[Vec<u8>], sel: &str, now: i64) -> Result<usize> {
    // Aus der Windows-Zertifikatsverwaltung kopierte Fingerabdrücke enthalten oft unsichtbare Steuerzeichen.
    let norm: String = sel
        .chars()
        .filter(|c| {
            !c.is_whitespace()
                && *c != ':'
                && !matches!(*c as u32, 0x200B..=0x200F | 0x202A..=0x202E | 0xFEFF)
        })
        .collect();
    let is_hash = matches!(norm.len(), 40 | 64) && norm.bytes().all(|b| b.is_ascii_hexdigit());
    if is_hash {
        let want = norm.to_ascii_lowercase();
        return certs
            .iter()
            .position(|d| {
                if want.len() == 40 {
                    hex_lower(&sha1::Sha1::digest(d)) == want
                } else {
                    hex_lower(&Sha256::digest(d)) == want
                }
            })
            .ok_or_else(|| {
                anyhow!("Im Zertifikatsspeicher (Eigene Zertifikate des Computers) gibt es kein Zertifikat mit privatem Schlüssel und diesem Fingerabdruck")
            });
    }
    let q = sel.trim().to_lowercase();
    let mut matches: Vec<(usize, CertMeta)> = certs
        .iter()
        .enumerate()
        .filter_map(|(i, d)| cert_meta(d).map(|m| (i, m)))
        .filter(|(_, m)| {
            m.cn.to_lowercase() == q || m.dns.contains(&q) || m.subject.to_lowercase().contains(&q)
        })
        .collect();
    if matches.is_empty() {
        bail!("Im Zertifikatsspeicher (Eigene Zertifikate des Computers) gibt es kein Zertifikat mit privatem Schlüssel, das zu „{sel}“ passt");
    }
    matches.retain(|(_, m)| m.not_before <= now && now <= m.not_after);
    matches
        .into_iter()
        .max_by_key(|(_, m)| m.not_after)
        .map(|(i, _)| i)
        .ok_or_else(|| anyhow!("Die Zertifikate zu „{sel}“ sind abgelaufen oder noch nicht gültig"))
}

/// Kette zum Zertifikat aus den übrigen Zertifikaten des Speichers aufbauen: Blatt zuerst, ohne Stammzertifikat.
pub fn assemble_chain(leaf: &[u8], pool: &[Vec<u8>], now: i64) -> Vec<Vec<u8>> {
    let mut chain = vec![leaf.to_vec()];
    let mut cur = cert_meta(leaf);
    for _ in 0..8 {
        let Some(c) = cur.take() else { break };
        if c.subject == c.issuer {
            break;
        }
        let best = pool
            .iter()
            .filter(|d| !chain.contains(d))
            .filter_map(|d| cert_meta(d).map(|m| (d, m)))
            .filter(|(_, m)| m.subject == c.issuer)
            .filter(|(_, m)| match (&c.aki, &m.ski) {
                (Some(a), Some(s)) => a == s,
                _ => true,
            })
            .max_by_key(|(_, m)| (m.not_before <= now && now <= m.not_after, m.not_after));
        match best {
            Some((d, m)) => {
                chain.push(d.clone());
                cur = Some(m);
            }
            None => break,
        }
    }
    // Ein Stammzertifikat (selbstsigniert) am Ende gehört nicht in die gesendete Kette.
    if chain.len() > 1 {
        if let Some(m) = cert_meta(&chain[chain.len() - 1]) {
            if m.subject == m.issuer {
                chain.pop();
            }
        }
    }
    chain
}

fn prepare_store(sel: &str) -> Result<Prepared> {
    let data = crate::winstore::read_store()?;
    let now = crate::util::now_secs_i64();
    let idx = pick_store_cert(&data.my, sel, now)?;
    let leaf = &data.my[idx];
    let chain = assemble_chain(leaf, &data.pool, now);
    let key = crate::winstore::open_key(leaf)?;
    let certs: Vec<CertificateDer<'static>> = chain
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let ck = CertifiedKey::new(certs, key);
    let info = describe(leaf, "Windows-Zertifikatsspeicher", chain.len())?;
    let mut warnings = Vec::new();
    if chain.len() == 1 && !info.self_signed {
        warnings.push("Die Zwischenzertifikate wurden im Zertifikatsspeicher nicht gefunden; Clients bekommen nur das Serverzertifikat.".to_string());
    }
    Ok(Prepared {
        key: Arc::new(ck),
        stamp: format!("{}:{}", info.fingerprint, chain.len()),
        info,
        warnings,
    })
}

fn prepare_external(s: &Settings) -> Result<Prepared> {
    match s.tls_source.as_str() {
        "files" => prepare_files(&s.tls_cert_file, &s.tls_key_file),
        "store" => prepare_store(&s.tls_store_match),
        other => bail!("Unbekannte Zertifikatsquelle „{other}“"),
    }
}

fn chain_to_pem(chain: &[Vec<u8>]) -> String {
    let mut out = String::new();
    for der in chain {
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        let b = B64.encode(der);
        for line in b.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap_or(""));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out
}

fn key_der_from(tag: u8, der: &[u8]) -> Result<PrivateKeyDer<'static>> {
    Ok(match tag {
        8 => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec())),
        1 => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der.to_vec())),
        5 => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der.to_vec())),
        _ => bail!("Unbekanntes Schlüsselformat"),
    })
}

fn name_to_string(n: &x509_parser::x509::X509Name<'_>) -> String {
    n.iter_common_name()
        .next()
        .and_then(|c| c.as_str().ok())
        .map_or_else(|| n.to_string(), str::to_string)
}

fn describe(der: &[u8], source: &str, chain_len: usize) -> Result<CertInfo> {
    let (_, c) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| anyhow!("Zertifikat nicht lesbar: {e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for g in &san.value.general_names {
            match g {
                x509_parser::extensions::GeneralName::DNSName(d) => names.push(d.to_string()),
                x509_parser::extensions::GeneralName::IPAddress(b) => {
                    if let Ok(a) = <[u8; 4]>::try_from(*b) {
                        names.push(IpAddr::from(a).to_string());
                    } else if let Ok(a) = <[u8; 16]>::try_from(*b) {
                        names.push(IpAddr::from(a).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    if names.is_empty() {
        names.push(name_to_string(c.subject()));
    }
    let fp = Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let now = crate::util::now_secs_i64();
    let not_after = c.validity().not_after.timestamp();
    Ok(CertInfo {
        subject: name_to_string(c.subject()),
        issuer: name_to_string(c.issuer()),
        not_before: c.validity().not_before.timestamp(),
        not_after,
        names,
        fingerprint: fp,
        source: source.to_string(),
        self_signed: c.subject() == c.issuer(),
        chain_len,
        expired: not_after < now,
    })
}

/// Prüft Kette und Schlüssel (passen sie zusammen? ist der Schlüssel brauchbar?) und baut den Schlüsselsatz für rustls.
fn build(l: &Loaded, source: &str) -> Result<(Arc<CertifiedKey>, CertInfo)> {
    if l.chain.is_empty() {
        bail!("Es wurde kein Zertifikat gefunden");
    }
    let key = key_der_from(l.key_tag, &l.key_der)?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| anyhow!("Der private Schlüssel hat ein nicht unterstütztes Format (unterstützt: RSA, ECDSA P-256/P-384, Ed25519; keine verschlüsselten Schlüssel)"))?;
    let chain: Vec<CertificateDer<'static>> = l
        .chain
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let ck = CertifiedKey::new(chain, signing);
    ck.keys_match()
        .map_err(|_| anyhow!("Der private Schlüssel gehört nicht zum Zertifikat"))?;
    let info = describe(&l.chain[0], source, l.chain.len())?;
    Ok((Arc::new(ck), info))
}

/// Kette ordnen: Blatt zuerst, danach jeweils der Aussteller.
fn order_chain(certs: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    if certs.len() < 2 {
        return certs;
    }
    let names: Vec<(String, String)> = certs
        .iter()
        .map(|d| {
            x509_parser::parse_x509_certificate(d)
                .map(|(_, c)| (c.subject().to_string(), c.issuer().to_string()))
                .unwrap_or_default()
        })
        .collect();
    let leaf = (0..certs.len())
        .find(|&i| {
            !(0..certs.len())
                .any(|j| j != i && names[j].1 == names[i].0 && names[j].0 != names[j].1)
        })
        .unwrap_or(0);
    let mut used = vec![false; certs.len()];
    let mut order = vec![leaf];
    used[leaf] = true;
    loop {
        let cur = *order.last().unwrap();
        let next = (0..certs.len()).find(|&j| !used[j] && names[j].0 == names[cur].1);
        match next {
            Some(j) => {
                used[j] = true;
                order.push(j);
            }
            None => break,
        }
    }
    for (j, u) in used.iter().enumerate() {
        if !u {
            order.push(j);
        }
    }
    order.into_iter().map(|i| certs[i].clone()).collect()
}

fn key_from_pem(pem: &[u8]) -> Result<(u8, Vec<u8>)> {
    if std::str::from_utf8(pem).is_ok_and(|t| t.contains("ENCRYPTED PRIVATE KEY")) {
        bail!("Der private Schlüssel ist verschlüsselt. Bitte einen unverschlüsselten Schlüssel (PEM) oder eine PFX-Datei verwenden.");
    }
    match PrivateKeyDer::from_pem_slice(pem) {
        Ok(PrivateKeyDer::Pkcs8(k)) => Ok((8, k.secret_pkcs8_der().to_vec())),
        Ok(PrivateKeyDer::Pkcs1(k)) => Ok((1, k.secret_pkcs1_der().to_vec())),
        Ok(PrivateKeyDer::Sec1(k)) => Ok((5, k.secret_sec1_der().to_vec())),
        Ok(_) => bail!("Unbekanntes Schlüsselformat"),
        Err(_) => bail!("Im Text steht kein privater Schlüssel (-----BEGIN PRIVATE KEY----- bzw. RSA/EC PRIVATE KEY)"),
    }
}

/// Zertifikat(e) und Schlüssel aus PEM-Text. Fehlt `key_pem`, wird der Schlüssel im Zertifikatstext gesucht.
pub fn parse_pem(cert_pem: &[u8], key_pem: Option<&[u8]>) -> Result<Loaded> {
    let certs: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(cert_pem)
        .map(|c| c.map(|c| c.as_ref().to_vec()))
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| anyhow!("Zertifikat nicht lesbar: {e}"))?;
    if certs.is_empty() {
        bail!("Im Text steht kein Zertifikat (-----BEGIN CERTIFICATE-----)");
    }
    if certs.len() > 10 {
        bail!("Die Zertifikatskette ist ungewöhnlich lang (mehr als 10 Zertifikate)");
    }
    let (key_tag, key_der) = key_from_pem(key_pem.unwrap_or(cert_pem))?;
    Ok(Loaded {
        chain: order_chain(certs),
        key_tag,
        key_der,
    })
}

pub fn parse_pfx(data: &[u8], password: &str) -> Result<Loaded> {
    if data.first() != Some(&0x30) {
        bail!("Das ist keine PFX-Datei (.pfx oder .p12)");
    }
    let ks = p12_keystore::KeyStore::from_pkcs12(data, password, p12_keystore::Pkcs12ImportPolicy::Relaxed)
        .map_err(|e| {
            let t = e.to_string();
            let tl = t.to_lowercase();
            if tl.contains("mac") || tl.contains("password") || tl.contains("decrypt") {
                anyhow!("Die PFX-Datei konnte nicht geöffnet werden: Das Kennwort stimmt nicht oder die Datei ist beschädigt")
            } else {
                anyhow!("Die PFX-Datei konnte nicht gelesen werden: {t}")
            }
        })?;
    let (_, kc) = ks
        .private_key_chain()
        .ok_or_else(|| anyhow!("Die PFX-Datei enthält kein Zertifikat mit privatem Schlüssel"))?;
    let chain: Vec<Vec<u8>> = kc.certs().iter().map(|c| c.as_der().to_vec()).collect();
    if chain.is_empty() {
        bail!("Die PFX-Datei enthält kein Zertifikat zum privaten Schlüssel");
    }
    Ok(Loaded {
        chain: order_chain(chain),
        key_tag: 8,
        key_der: kc.key().as_der().to_vec(),
    })
}

/// Datum (UTC) aus Sekunden seit 1970
fn ymd(secs: i64) -> (u16, u8, u8) {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((if m <= 2 { y + 1 } else { y }) as u16, m as u8, d as u8)
}

/// Selbstsigniertes Zertifikat (ECDSA P-256) für die genannten DNS-Namen und IP-Adressen.
pub fn generate_self_signed(names: &[String], days: u32) -> Result<Loaded> {
    let names: Vec<String> = names
        .iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    if names.is_empty() {
        bail!("Mindestens ein Name oder eine IP-Adresse ist nötig");
    }
    if names.len() > 50 {
        bail!("Höchstens 50 Namen");
    }
    if !(1..=3650).contains(&days) {
        bail!("Gültigkeit: 1 bis 3650 Tage");
    }
    let mut sans = Vec::new();
    for n in &names {
        if let Ok(ip) = n.parse::<IpAddr>() {
            sans.push(rcgen::SanType::IpAddress(ip));
        } else {
            let ok = n.len() <= 253
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'*');
            if !ok {
                bail!("„{n}“ ist kein gültiger Name");
            }
            sans.push(rcgen::SanType::DnsName(
                rcgen::string::Ia5String::try_from(n.clone())
                    .map_err(|_| anyhow!("„{n}“ ist kein gültiger Name"))?,
            ));
        }
    }
    let mut params =
        rcgen::CertificateParams::new(Vec::<String>::new()).context("Zertifikatsvorlage")?;
    params.subject_alt_names = sans;
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, names[0].clone());
    dn.push(rcgen::DnType::OrganizationName, "WinCache");
    params.distinguished_name = dn;
    let now = crate::util::now_secs_i64();
    let (y1, m1, d1) = ymd(now - 86_400);
    let (y2, m2, d2) = ymd(now + i64::from(days) * 86_400);
    params.not_before = rcgen::date_time_ymd(y1 as i32, m1, d1);
    params.not_after = rcgen::date_time_ymd(y2 as i32, m2, d2);
    let key = rcgen::KeyPair::generate().context("Schlüsselerzeugung")?;
    let cert = params.self_signed(&key).context("Zertifikat erzeugen")?;
    Ok(Loaded {
        chain: vec![cert.der().to_vec()],
        key_tag: 8,
        key_der: key.serialize_der(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(ymd(0), (1970, 1, 1));
        assert_eq!(ymd(1_800_000_000), (2027, 1, 15));
        assert_eq!(ymd(951_782_400), (2000, 2, 29));
    }

    #[test]
    fn self_signed_roundtrip() {
        let l =
            generate_self_signed(&["cache.firma.example".into(), "10.1.2.3".into()], 365).unwrap();
        let (_, info) = build(&l, "selbstsigniert").unwrap();
        assert!(info.self_signed && !info.expired);
        assert!(info.names.contains(&"cache.firma.example".to_string()));
        assert!(info.names.contains(&"10.1.2.3".to_string()));
        assert_eq!(info.subject, "cache.firma.example");
        assert!(info.fingerprint.contains(':'));
        assert!(info.not_after > info.not_before + 300 * 86_400);

        // als PEM exportieren und wieder einlesen
        let pem = chain_to_pem(&l.chain);
        let key_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            B64.encode(&l.key_der)
        );
        let l2 = parse_pem(pem.as_bytes(), Some(key_pem.as_bytes())).unwrap();
        assert_eq!(l2.chain, l.chain);
        assert!(build(&l2, "PEM").is_ok());
        // Schlüssel im selben Text
        let both = format!("{pem}{key_pem}");
        assert!(parse_pem(both.as_bytes(), None).is_ok());
    }

    #[test]
    fn mismatched_key_is_rejected() {
        let a = generate_self_signed(&["a.example".into()], 10).unwrap();
        let b = generate_self_signed(&["b.example".into()], 10).unwrap();
        let mixed = Loaded {
            chain: a.chain.clone(),
            key_tag: b.key_tag,
            key_der: b.key_der.clone(),
        };
        let err = build(&mixed, "x").err().unwrap().to_string();
        assert!(err.contains("gehört nicht zum Zertifikat"), "{err}");
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_pem(b"kein pem", None).is_err());
        assert!(parse_pfx(b"kein pfx", "x").is_err());
        assert!(generate_self_signed(&[], 10).is_err());
        assert!(generate_self_signed(&["a b".into()], 10).is_err());
        assert!(generate_self_signed(&["a.example".into()], 0).is_err());
        let l = generate_self_signed(&["a.example".into()], 10).unwrap();
        let pem = chain_to_pem(&l.chain);
        let err = parse_pem(pem.as_bytes(), None).err().unwrap().to_string();
        assert!(err.contains("privater Schlüssel"), "{err}");
        let enc =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(parse_pem(pem.as_bytes(), Some(enc.as_bytes()))
            .err()
            .unwrap()
            .to_string()
            .contains("verschlüsselt"));
    }

    #[test]
    fn chain_is_ordered_leaf_first() {
        let a = generate_self_signed(&["a.example".into()], 10).unwrap();
        let b = generate_self_signed(&["b.example".into()], 10).unwrap();
        // zwei unabhängige selbstsignierte Zertifikate: Reihenfolge bleibt erhalten
        let o = order_chain(vec![a.chain[0].clone(), b.chain[0].clone()]);
        assert_eq!(o.len(), 2);
    }

    // --- Zertifikat aus Dateien ----------------------------------------------------------------

    fn pem_of(l: &Loaded) -> (String, String) {
        (
            chain_to_pem(&l.chain),
            format!(
                "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
                B64.encode(&l.key_der)
            ),
        )
    }

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("wc-tls-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn write_mode(path: &std::path::Path, data: &str, _mode: u32) {
        std::fs::write(path, data).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(_mode)).unwrap();
        }
    }

    #[test]
    fn files_roundtrip_and_reload_stamp() {
        let d = tmp_dir("files");
        let l = generate_self_signed(&["datei.example".into()], 30).unwrap();
        let (cert, key) = pem_of(&l);
        let (cp, kp) = (d.join("cert.pem"), d.join("key.pem"));
        write_mode(&cp, &cert, 0o644);
        write_mode(&kp, &key, 0o600);
        let (c, k) = (cp.to_str().unwrap(), kp.to_str().unwrap());
        let p = prepare_files(c, k).unwrap();
        assert_eq!(p.info.subject, "datei.example");
        assert_eq!(p.info.source, "PEM-Datei");
        assert!(p.warnings.is_empty());

        // Erneuerung: neue Datei mit anderem Inhalt -> anderer Stempel
        let l2 = generate_self_signed(&["datei.example".into(), "10.0.0.9".into()], 60).unwrap();
        let (cert2, key2) = pem_of(&l2);
        write_mode(&cp, &cert2, 0o644);
        write_mode(&kp, &key2, 0o600);
        let p2 = prepare_files(c, k).unwrap();
        assert_ne!(p.stamp, p2.stamp);
        assert_ne!(p.info.fingerprint, p2.info.fingerprint);

        // Schlüssel in der Zertifikatsdatei
        let both = d.join("both.pem");
        write_mode(&both, &format!("{cert}{key}"), 0o600);
        assert!(prepare_files(both.to_str().unwrap(), "").is_ok());
        assert!(prepare_files(both.to_str().unwrap(), both.to_str().unwrap()).is_ok());

        // Fehler: fehlende Datei, falscher Schlüssel, Verzeichnis
        let e = prepare_files(d.join("fehlt.pem").to_str().unwrap(), k)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("nicht gefunden"), "{e}");
        let (_, other_key) = pem_of(&generate_self_signed(&["x.example".into()], 5).unwrap());
        write_mode(&kp, &other_key, 0o600);
        let e = prepare_files(c, k).err().unwrap().to_string();
        assert!(e.contains("gehört nicht zum Zertifikat"), "{e}");
        let e = prepare_files(d.to_str().unwrap(), k)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("keine Datei"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn key_file_permissions_are_checked() {
        let d = tmp_dir("perm");
        let l = generate_self_signed(&["rechte.example".into()], 30).unwrap();
        let (cert, key) = pem_of(&l);
        let (cp, kp) = (d.join("cert.pem"), d.join("key.pem"));
        write_mode(&cp, &cert, 0o644);
        let (c, k) = (cp.to_str().unwrap(), kp.to_str().unwrap());
        for mode in [0o644, 0o604, 0o666] {
            write_mode(&kp, &key, mode);
            let e = prepare_files(c, k).err().unwrap().to_string();
            assert!(e.contains("für alle Benutzer"), "{mode:o}: {e}");
        }
        write_mode(&kp, &key, 0o640);
        assert!(prepare_files(c, k).unwrap().warnings.is_empty());
        write_mode(&kp, &key, 0o660);
        assert_eq!(prepare_files(c, k).unwrap().warnings.len(), 1);
        // Zertifikat und Schlüssel in einer Datei: die Datei wird wie ein Schlüssel behandelt
        write_mode(&cp, &format!("{cert}{key}"), 0o644);
        assert!(prepare_files(c, "").is_err());
        write_mode(&cp, &format!("{cert}{key}"), 0o600);
        assert!(prepare_files(c, "").is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    // --- Auswahl im Zertifikatsspeicher ---------------------------------------------------------

    fn sha1_colon(d: &[u8]) -> String {
        sha1::Sha1::digest(d)
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    #[test]
    fn store_pick_by_thumbprint_and_name() {
        let a = generate_self_signed(&["cache.firma.example".into()], 30).unwrap();
        let b = generate_self_signed(&["cache.firma.example".into()], 400).unwrap();
        let c = generate_self_signed(&["anders.example".into(), "10.1.1.1".into()], 30).unwrap();
        let certs = vec![a.chain[0].clone(), b.chain[0].clone(), c.chain[0].clone()];
        let now = crate::util::now_secs_i64();

        // SHA-1 mit Doppelpunkten, in Kleinbuchstaben mit Leerzeichen und mit unsichtbarem Zeichen aus der MMC
        let t = sha1_colon(&certs[2]);
        assert_eq!(pick_store_cert(&certs, &t, now).unwrap(), 2);
        let t2 = format!("\u{200e}{}", t.replace(':', " ").to_lowercase());
        assert_eq!(pick_store_cert(&certs, &t2, now).unwrap(), 2);
        // SHA-256
        let fp = describe(&certs[0], "x", 1).unwrap().fingerprint;
        assert_eq!(pick_store_cert(&certs, &fp, now).unwrap(), 0);
        assert!(pick_store_cert(&certs, &"00".repeat(20), now).is_err());

        // Name: CN, SAN, Teil des Inhabers, Groß-/Kleinschreibung egal; das später ablaufende Zertifikat gewinnt
        assert_eq!(
            pick_store_cert(&certs, "cache.firma.example", now).unwrap(),
            1
        );
        assert_eq!(
            pick_store_cert(&certs, "CACHE.firma.EXAMPLE", now).unwrap(),
            1
        );
        assert!(pick_store_cert(&certs, "10.1.1.1", now).is_err()); // IP-SAN wird nicht als Name gewertet
        assert_eq!(pick_store_cert(&certs, "anders", now).unwrap(), 2);
        assert!(pick_store_cert(&certs, "gibt-es-nicht", now)
            .err()
            .unwrap()
            .to_string()
            .contains("passt"));
        // in der Zukunft sind alle abgelaufen, nur das 400-Tage-Zertifikat gilt noch nach 100 Tagen
        let later = now + 100 * 86_400;
        assert_eq!(
            pick_store_cert(&certs, "cache.firma.example", later).unwrap(),
            1
        );
        let much_later = now + 1000 * 86_400;
        let e = pick_store_cert(&certs, "cache.firma.example", much_later)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("abgelaufen"), "{e}");
        // nach Fingerabdruck wird auch ein abgelaufenes Zertifikat gewählt (bewusste Entscheidung des Administrators)
        assert_eq!(pick_store_cert(&certs, &t, much_later).unwrap(), 2);
    }

    fn ca_signed(
        cn: &str,
        ca: bool,
        issuer: Option<(&rcgen::CertificateParams, &rcgen::KeyPair)>,
    ) -> (Vec<u8>, rcgen::CertificateParams, rcgen::KeyPair) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, cn);
        params.distinguished_name = dn;
        if ca {
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        }
        let cert = match issuer {
            None => params.self_signed(&key).unwrap(),
            Some((ip, ik)) => {
                let issuer = rcgen::Issuer::new(ip.clone(), ik);
                params.signed_by(&key, &issuer).unwrap()
            }
        };
        (cert.der().to_vec(), params, key)
    }

    #[test]
    fn store_chain_is_built_without_root() {
        let (root, rp, rk) = ca_signed("Test Root", true, None);
        let (inter, ip, ik) = ca_signed("Test Zwischen", true, Some((&rp, &rk)));
        let (leaf, _, _) = ca_signed("blatt.example", false, Some((&ip, &ik)));
        let (other, _, _) = ca_signed("Fremd", true, None);
        let now = crate::util::now_secs_i64();
        let pool = vec![root.clone(), other, inter.clone(), leaf.clone()];
        let chain = assemble_chain(&leaf, &pool, now);
        assert_eq!(chain, vec![leaf.clone(), inter.clone()]);
        // ohne Zwischenzertifikat im Speicher bleibt nur das Blatt
        assert_eq!(
            assemble_chain(&leaf, std::slice::from_ref(&root), now),
            vec![leaf.clone()]
        );
        // selbstsigniertes Zertifikat: nur es selbst
        assert_eq!(assemble_chain(&root, &pool, now), vec![root]);
    }

    #[cfg(not(windows))]
    #[test]
    fn store_source_unavailable_off_windows() {
        assert!(prepare_store("x").is_err());
    }

    /// Vollständiger TLS-Handshake (1.3 und 1.2) gegen den Schlüsselsatz; der Client prüft die Signatur des Servers
    /// mit dem öffentlichen Schlüssel des Zertifikats (die Vertrauenskette bleibt außer Acht).
    async fn handshake(key: Arc<CertifiedKey>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let prov = crate::db::crypto_provider();
        let resolver = Arc::new(Resolver {
            cur: RwLock::new(Some(key)),
        });
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(prov.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(resolver),
        );
        for v in [&rustls::version::TLS13, &rustls::version::TLS12] {
            let client_cfg = rustls::ClientConfig::builder_with_provider(prov.clone())
                .with_protocol_versions(&[v])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(crate::db::NoVerify(prov.clone())))
                .with_no_client_auth();
            let (a, b) = tokio::io::duplex(64 * 1024);
            let acceptor = TlsAcceptor::from(server_cfg.clone());
            let server = tokio::spawn(async move {
                let mut s = acceptor.accept(a).await.unwrap();
                let mut buf = [0u8; 4];
                s.read_exact(&mut buf).await.unwrap();
                s.write_all(&buf).await.unwrap();
                s.shutdown().await.ok();
            });
            let conn = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let name = rustls::pki_types::ServerName::try_from("irgendein.name.example").unwrap();
            let mut c = conn.connect(name, b).await.unwrap();
            c.write_all(b"ping").await.unwrap();
            let mut back = [0u8; 4];
            c.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"ping");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn handshake_with_certificate_from_files() {
        let d = tmp_dir("hs");
        let l = generate_self_signed(&["hs.example".into()], 30).unwrap();
        let (cert, key) = pem_of(&l);
        let (cp, kp) = (d.join("cert.pem"), d.join("key.pem"));
        write_mode(&cp, &cert, 0o644);
        write_mode(&kp, &key, 0o600);
        let p = prepare_files(cp.to_str().unwrap(), kp.to_str().unwrap()).unwrap();
        handshake(p.key).await;
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Nur in der Windows-CI: Zertifikate (Thumbprint oder Name, mit Semikolon getrennt) aus LocalMachine\My. Der
    /// Schlüssel bleibt im Speicher; die Signatur kommt von CNG.
    #[cfg(windows)]
    #[tokio::test]
    async fn handshake_with_windows_store_certificate() {
        let Ok(list) = std::env::var("WINCACHE_TEST_STORE_MATCH") else {
            return;
        };
        for sel in list.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let p = prepare_store(sel).unwrap_or_else(|e| panic!("{sel}: {e:#}"));
            assert_eq!(p.info.source, "Windows-Zertifikatsspeicher");
            handshake(p.key).await;
        }
    }
}

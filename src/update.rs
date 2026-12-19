//! Selbst-Update über GitHub-Releases.
//!
//! Ablauf: neuestes Release abfragen → passendes Paket wählen (.deb bzw. Windows-Installer) →
//! SHA-256 gegen die veröffentlichte `SHA256SUMS` prüfen → Paket übergeben.
//! Ist im Web-Interface ein öffentlicher Schlüssel (Ed25519, RSA oder ECDSA) hinterlegt, muss zusätzlich die abgetrennte
//! Signatur `SHA256SUMS.sig` über die `SHA256SUMS` stimmen; sonst wird das Update abgelehnt.
//! Linux: Datei `<data-dir>/updates/pending.deb`, ein root-Dienst (systemd path unit) installiert sie.
//! Windows: die vom Installer angelegte Aufgabe "WinCacheUpdate" (SYSTEM, nur auf Anforderung) startet den Inno-Setup-Installer;
//! der Dienst selbst läuft ohne erhöhte Rechte und darf nur diese Aufgabe starten.

use crate::{
    config::VERSION,
    settings::{Hub, Snapshot},
    util::now_secs,
};
use anyhow::{anyhow, bail, Context, Result};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{fs, io::AsyncWriteExt, sync::Mutex as AsyncMutex};

const MAX_PACKAGE_BYTES: u64 = 600 * 1024 * 1024;
const MAX_JSON_BYTES: usize = 8 * 1024 * 1024;
const MAX_SUMS_BYTES: usize = 1024 * 1024;
const MANUAL_CHECK_MIN_SECS: u64 = 10;
const INSTALL_TIMEOUT_SECS: u64 = 600;
const WINDOWS_TASK: &str = "WinCacheUpdate";

/// Pfad des Update-Helfers (root-Dienst), den das deb-Paket mitbringt.
/// `WINCACHE_APPLY_HELPER` überschreibt ihn (Tests).
fn helper_path() -> PathBuf {
    std::env::var_os("WINCACHE_APPLY_HELPER").map_or_else(
        || PathBuf::from("/usr/lib/wincache/apply-update"),
        PathBuf::from,
    )
}

// ---------------------------------------------------------------------------
// Versionen
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub struct Ver {
    nums: Vec<u64>,
    pre: Option<String>,
}

pub fn parse_version(s: &str) -> Option<Ver> {
    let s = s.trim().trim_start_matches(['v', 'V']);
    let s = s.split('+').next()?;
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (s, None),
    };
    let nums: Option<Vec<u64>> = core.split('.').map(|p| p.parse().ok()).collect();
    let nums = nums.filter(|n| !n.is_empty())?;
    Some(Ver { nums, pre })
}

fn cmp_pre(a: &str, b: &str) -> Ordering {
    let (mut ai, mut bi) = (a.split('.'), b.split('.'));
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) => {
                let o = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(p), Ok(q)) => p.cmp(&q),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    _ => x.cmp(y),
                };
                if o != Ordering::Equal {
                    return o;
                }
            }
        }
    }
}

impl Ord for Ver {
    fn cmp(&self, other: &Self) -> Ordering {
        let n = self.nums.len().max(other.nums.len());
        for i in 0..n {
            let o = self
                .nums
                .get(i)
                .copied()
                .unwrap_or(0)
                .cmp(&other.nums.get(i).copied().unwrap_or(0));
            if o != Ordering::Equal {
                return o;
            }
        }
        match (&self.pre, &other.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater,
            (Some(_), None) => Ordering::Less,
            (Some(a), Some(b)) => cmp_pre(a, b),
        }
    }
}

impl PartialOrd for Ver {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// `true`, wenn `candidate` neuer als `current` ist (unlesbare Versionen gelten nie als neuer).
pub fn is_newer(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// GitHub-Antworten, Paketauswahl, Prüfsummen
// ---------------------------------------------------------------------------

#[derive(Deserialize, Clone, Debug)]
struct GhAsset {
    name: String,
    #[serde(default)]
    size: u64,
    url: String,
    browser_download_url: Option<String>,
}

#[derive(Deserialize, Debug)]
struct GhRelease {
    tag_name: String,
    name: Option<String>,
    body: Option<String>,
    html_url: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Deb(&'static str),
    Exe,
}

pub fn current_target() -> Option<Target> {
    if cfg!(windows) {
        return (std::env::consts::ARCH == "x86_64").then_some(Target::Exe);
    }
    if cfg!(target_os = "linux") {
        return match std::env::consts::ARCH {
            "x86_64" => Some(Target::Deb("amd64")),
            "aarch64" => Some(Target::Deb("arm64")),
            _ => None,
        };
    }
    None
}

fn pick_asset(assets: &[GhAsset], target: Target) -> Option<&GhAsset> {
    assets.iter().find(|a| {
        let n = a.name.to_ascii_lowercase();
        match target {
            Target::Deb(arch) => n.starts_with("wincache_") && n.ends_with(&format!("_{arch}.deb")),
            Target::Exe => n.starts_with("wincache-setup-") && n.ends_with(".exe"),
        }
    })
}

/// Zeile `<sha256>  <name>` (auch `<sha256> *<name>`) aus einer SHA256SUMS-Datei.
pub fn parse_sums(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        let (hash, file) = (it.next()?, it.next()?);
        let file = file.strip_prefix('*').unwrap_or(file);
        (file == name && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
    })
}

fn same_origin(a: &str, b: &str) -> bool {
    match (reqwest::Url::parse(a), reqwest::Url::parse(b)) {
        (Ok(a), Ok(b)) => {
            a.scheme() == b.scheme()
                && a.host_str() == b.host_str()
                && a.port_or_known_default() == b.port_or_known_default()
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Einstellungen
// ---------------------------------------------------------------------------

/// Wirksame Update-Einstellungen (kommen aus der Datenbank; im Web-Interface änderbar).
#[derive(Clone, Debug)]
pub struct Settings {
    pub repo: String,
    pub token: Option<String>,
    pub prereleases: bool,
    pub auto: bool,
    /// Leer = Einstellungen des Systems (HTTPS_PROXY u. a.), `direct` = ohne Proxy, sonst eine Proxy-URL.
    pub proxy: String,
    /// Zusätzliche Zertifizierungsstellen (PEM), denen für Update-Abfragen vertraut wird
    pub ca_pem: String,
    /// Öffentlicher Schlüssel (PEM) zur Signaturprüfung; leer = keine Prüfung
    pub pubkey_pem: String,
    pub notify_only: bool,
    pub check_hours: u64,
}

impl Settings {
    pub fn from_snapshot(sn: &Snapshot) -> Self {
        Self {
            repo: sn.s.update_repo.clone(),
            token: sn.update_token.clone().filter(|t| !t.is_empty()),
            prereleases: sn.s.update_prereleases,
            auto: sn.s.update_auto,
            proxy: sn.update_proxy.clone(),
            ca_pem: sn.s.update_ca_pem.clone(),
            pubkey_pem: sn.s.update_pubkey_pem.clone(),
            notify_only: sn.s.update_notify_only,
            check_hours: sn.s.update_check_hours,
        }
    }
}

// ---------------------------------------------------------------------------
// Signaturprüfung (Verfahren folgt der Art des hinterlegten Schlüssels)
// ---------------------------------------------------------------------------

/// Name der abgetrennten Signatur im Release (Signatur über die Datei `SHA256SUMS`).
pub const SIG_ASSET: &str = "SHA256SUMS.sig";

/// Schlüsselart des hinterlegten öffentlichen Schlüssels; das Signaturverfahren ergibt sich daraus.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyKind {
    Ed25519,
    /// RSA, PKCS#1 v1.5 mit SHA-256 (mindestens 2048 Bit)
    Rsa,
    /// ECDSA P-256 mit SHA-256 (DER-Signatur)
    EcP256,
    /// ECDSA P-384 mit SHA-384 (DER-Signatur)
    EcP384,
}

impl KeyKind {
    pub fn name(self) -> &'static str {
        match self {
            KeyKind::Ed25519 => "Ed25519",
            KeyKind::Rsa => "RSA (PKCS#1 v1.5, SHA-256)",
            KeyKind::EcP256 => "ECDSA P-256 (SHA-256)",
            KeyKind::EcP384 => "ECDSA P-384 (SHA-384)",
        }
    }

    fn algorithm(self) -> &'static dyn ring::signature::VerificationAlgorithm {
        match self {
            KeyKind::Ed25519 => &ring::signature::ED25519,
            KeyKind::Rsa => &ring::signature::RSA_PKCS1_2048_8192_SHA256,
            KeyKind::EcP256 => &ring::signature::ECDSA_P256_SHA256_ASN1,
            KeyKind::EcP384 => &ring::signature::ECDSA_P384_SHA384_ASN1,
        }
    }
}

/// Liest einen öffentlichen Schlüssel (`BEGIN PUBLIC KEY`, auch `BEGIN RSA PUBLIC KEY`) beliebiger gängiger Art
/// (Ed25519, RSA, ECDSA P-256/P-384) und gibt Art und Schlüsselbytes zurück.
pub fn parse_pubkey(pem: &str) -> Result<(KeyKind, Vec<u8>)> {
    use x509_parser::{oid_registry, prelude::FromDer, x509::SubjectPublicKeyInfo};
    let mut it = x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes());
    let p = it
        .next()
        .ok_or_else(|| anyhow!("Kein PEM-Block gefunden"))?
        .map_err(|e| anyhow!("PEM nicht lesbar: {e}"))?;
    if it.next().is_some() {
        bail!("Es darf nur ein öffentlicher Schlüssel hinterlegt werden");
    }
    match p.label.as_str() {
        "RSA PUBLIC KEY" => {
            check_rsa_size(&p.contents)?;
            return Ok((KeyKind::Rsa, p.contents));
        }
        "PUBLIC KEY" => {}
        other => {
            bail!("Erwartet wird ein öffentlicher Schlüssel (BEGIN PUBLIC KEY), gefunden: {other}")
        }
    }
    let (rest, spki) = SubjectPublicKeyInfo::from_der(&p.contents)
        .map_err(|_| anyhow!("Öffentlicher Schlüssel nicht lesbar"))?;
    if !rest.is_empty() {
        bail!("Öffentlicher Schlüssel nicht lesbar (Daten nach dem Schlüssel)");
    }
    let oid = &spki.algorithm.algorithm;
    let key = spki.subject_public_key.data.to_vec();
    if *oid == oid_registry::OID_SIG_ED25519 {
        if key.len() != 32 {
            bail!("Ed25519-Schlüssel hat die falsche Länge");
        }
        Ok((KeyKind::Ed25519, key))
    } else if *oid == oid_registry::OID_PKCS1_RSAENCRYPTION {
        check_rsa_size(&key)?;
        Ok((KeyKind::Rsa, key))
    } else if *oid == oid_registry::OID_KEY_TYPE_EC_PUBLIC_KEY {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .ok_or_else(|| anyhow!("ECDSA-Schlüssel ohne benannte Kurve"))?;
        if curve == oid_registry::OID_EC_P256 {
            Ok((KeyKind::EcP256, key))
        } else if curve == oid_registry::OID_NIST_EC_P384 {
            Ok((KeyKind::EcP384, key))
        } else {
            bail!("Nicht unterstützte ECDSA-Kurve (unterstützt: P-256, P-384)")
        }
    } else {
        bail!("Nicht unterstützte Schlüsselart (unterstützt: Ed25519, RSA ab 2048 Bit, ECDSA P-256/P-384)")
    }
}

fn check_rsa_size(pkcs1: &[u8]) -> Result<()> {
    // Grobe Prüfung: ring lehnt zu kleine/zu große Schlüssel beim Prüfen ab; hier nur offensichtlich Unbrauchbares
    if pkcs1.len() < 256 + 10 {
        bail!("RSA-Schlüssel zu klein (mindestens 2048 Bit)");
    }
    if pkcs1.first() != Some(&0x30) {
        bail!("RSA-Schlüssel nicht lesbar");
    }
    Ok(())
}

/// Prüft die Signatur über `data`. Das Verfahren folgt der Art des Schlüssels; die Signatur darf roh oder als Base64-Text vorliegen.
pub fn verify_signature(pubkey_pem: &str, data: &[u8], sig: &[u8]) -> Result<()> {
    use base64::Engine;
    let (kind, key) = parse_pubkey(pubkey_pem)?;
    let mut candidates: Vec<Vec<u8>> = vec![sig.to_vec()];
    let text: String = String::from_utf8_lossy(sig)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if let Ok(d) = base64::engine::general_purpose::STANDARD.decode(text.as_bytes()) {
        candidates.push(d);
    }
    let pk = ring::signature::UnparsedPublicKey::new(kind.algorithm(), key);
    if candidates.iter().any(|c| pk.verify(data, c).is_ok()) {
        Ok(())
    } else {
        Err(anyhow!("Signatur ungültig"))
    }
}

/// Akzeptiert `Owner/Name` sowie `https://github.com/Owner/Name(.git)`.
pub fn normalize_repo(input: &str) -> Result<String> {
    let mut s = input.trim();
    for p in ["https://github.com/", "http://github.com/", "github.com/"] {
        if let Some(r) = s.strip_prefix(p) {
            s = r;
            break;
        }
    }
    let s = s.trim_end_matches('/');
    let s = s.strip_suffix(".git").unwrap_or(s);
    let ok_part = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && !p.starts_with('.')
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    match s.split_once('/') {
        Some((o, n)) if ok_part(o) && ok_part(n) => Ok(format!("{o}/{n}")),
        _ => bail!("Repository muss die Form Besitzer/Name haben (z. B. Wolken-Group/WinCache)"),
    }
}

/// Prüft die Proxy-Einstellung und gibt die bereinigte Form zurück ("", "direct" oder eine URL).
pub fn normalize_proxy(input: &str) -> Result<String> {
    let t = input.trim();
    if t.is_empty() {
        return Ok(String::new());
    }
    if matches!(
        t.to_ascii_lowercase().as_str(),
        "direct" | "direkt" | "none"
    ) {
        return Ok("direct".into());
    }
    if t.len() > 300 || !t.chars().all(|c| c.is_ascii_graphic()) {
        bail!("Proxy-Adresse enthält ungültige Zeichen");
    }
    let with_scheme = if t.contains("://") {
        t.to_string()
    } else {
        format!("http://{t}")
    };
    let url = reqwest::Url::parse(&with_scheme)
        .map_err(|_| anyhow!("Proxy-Adresse ist ungültig (erwartet: http://Server:Port)"))?;
    if !matches!(url.scheme(), "http" | "https") {
        bail!("Proxy-Adresse muss mit http:// oder https:// beginnen");
    }
    match url.host_str() {
        Some(h) if !h.is_empty() => {}
        _ => bail!("Proxy-Adresse enthält keinen Servernamen"),
    }
    reqwest::Proxy::all(url.as_str())
        .map_err(|e| anyhow!("Proxy-Adresse nicht verwendbar: {e}"))?;
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Proxy-Adresse ohne Zugangsdaten (für die Anzeige).
pub fn mask_proxy(p: &str) -> (String, bool) {
    match reqwest::Url::parse(p) {
        Ok(mut u) if !u.username().is_empty() || u.password().is_some() => {
            let _ = u.set_username("***");
            let _ = u.set_password(None);
            (u.as_str().trim_end_matches('/').to_string(), true)
        }
        _ => (p.to_string(), false),
    }
}

fn build_client(proxy: &str, ca_pem: &str) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(60));
    match proxy {
        "" => {}
        "direct" => b = b.no_proxy(),
        url => b = b.proxy(reqwest::Proxy::all(url).context("Proxy-Adresse nicht verwendbar")?),
    }
    if !ca_pem.trim().is_empty() {
        use rustls::pki_types::{pem::PemObject, CertificateDer};
        let mut n = 0;
        for der in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            let der =
                der.map_err(|e| anyhow!("Zusätzliche Zertifizierungsstelle nicht lesbar: {e}"))?;
            let cert = reqwest::Certificate::from_der(der.as_ref())
                .context("Zusätzliche Zertifizierungsstelle nicht verwendbar")?;
            b = b.add_root_certificate(cert);
            n += 1;
        }
        if n == 0 {
            bail!("Im Text der zusätzlichen Zertifizierungsstelle steht kein Zertifikat");
        }
    }
    b.build()
        .context("HTTP-Client für Updates konnte nicht erstellt werden")
}

fn is_cert_text(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    m.contains("certificate") || m.contains("unknownissuer") || m.contains("invalid peer")
}

pub fn is_cert_error(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<reqwest::Error>()
            .is_some_and(|re| is_cert_text(&format!("{re:?}")))
    })
}

/// Fehlertext mit der ganzen Ursachenkette und, bei Verbindungsproblemen, einem Hinweis.
pub fn describe_error(e: &anyhow::Error) -> String {
    let mut text = format!("{e:#}");
    let mut hint = None;
    for cause in e.chain() {
        if let Some(re) = cause.downcast_ref::<reqwest::Error>() {
            if is_cert_text(&format!("{re:?}")) {
                hint = Some("Das Zertifikat des Servers konnte nicht geprüft werden. Entweder fehlt dem Rechner das Stammzertifikat der Aussteller-Kette, oder ein Proxy/eine Firewall ersetzt das Zertifikat (Aussteller siehe oben).");
            } else if re.is_connect() || re.is_timeout() || re.is_request() {
                hint = Some("Läuft der Zugang ins Internet über einen Proxy? Dann unter „Repository und Zugriff ändern“ den Proxy eintragen (der Dienst läuft als SYSTEM und kennt die Proxy-Einstellungen von Benutzern nicht).");
            }
        }
    }
    if let Some(h) = hint {
        text.push_str(" – ");
        text.push_str(h);
    }
    text
}

pub fn validate_token(t: &str) -> Result<()> {
    if t.len() > 255 || !t.chars().all(|c| c.is_ascii_graphic()) {
        bail!("Token enthält ungültige Zeichen");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Zustand
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Serialize, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Idle,
    Checking,
    Downloading,
    Installing,
}

#[derive(Clone, Serialize, Debug)]
pub struct Latest {
    pub version: String,
    pub tag: String,
    pub title: Option<String>,
    pub url: Option<String>,
    pub published_at: Option<String>,
    pub prerelease: bool,
    pub notes: String,
    pub asset: Option<String>,
    pub asset_size: Option<u64>,
    pub has_checksums: bool,
    pub has_signature: bool,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct LastResult {
    pub target: String,
    pub ok: bool,
    pub message: String,
    pub at: u64,
}

#[derive(Default)]
struct State {
    latest: Option<Latest>,
    checked_at: u64,
    last_error: Option<String>,
    status: Status,
    status_since: u64,
    message: Option<String>,
    last_result: Option<LastResult>,
}

#[derive(Serialize, Deserialize)]
struct Marker {
    target: String,
    started: u64,
}

struct Found {
    latest: Latest,
    asset: Option<GhAsset>,
    sums: Option<GhAsset>,
    sig: Option<GhAsset>,
}

pub struct Updater {
    source: Box<dyn Fn() -> Settings + Send + Sync>,
    api: String,
    first_check_secs: u64,
    data_dir: PathBuf,
    /// Hier legt der root-Helfer (Linux) das Ergebnis der Installation ab.
    result_dir: PathBuf,
    state: Mutex<State>,
    busy: AsyncMutex<()>,
}

fn http_error(status: reqwest::StatusCode, what: &str) -> anyhow::Error {
    match status.as_u16() {
        404 => anyhow!("{what}: nicht gefunden – Repository, veröffentlichtes Release und Zugriff prüfen (private Repositories brauchen einen Token)"),
        401 => anyhow!("{what}: Zugriff verweigert (401) – Token ungültig oder abgelaufen"),
        403 | 429 => anyhow!("{what}: von GitHub abgelehnt ({status}) – API-Limit erreicht oder Token ohne Berechtigung"),
        c => anyhow!("{what}: GitHub antwortete mit HTTP {c}"),
    }
}

async fn read_limited(resp: reqwest::Response, max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut s = resp.bytes_stream();
    while let Some(chunk) = s.next().await {
        let chunk = chunk.context("Download unterbrochen")?;
        if out.len() + chunk.len() > max {
            bail!("Antwort ist größer als erlaubt");
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Befehle, mit denen unter Windows die vorbereitete Update-Aufgabe (SYSTEM, vom Installer angelegt) gestartet wird.
/// Der Dienst übergibt nur die Datei `updates\setup.exe`; Aufruf und Rechte legt die Aufgabe fest.
/// Reine Funktion, damit sie ohne Windows testbar ist.
pub fn windows_update_commands() -> Vec<Vec<String>> {
    vec![vec![
        "schtasks".to_string(),
        "/Run".to_string(),
        "/TN".to_string(),
        WINDOWS_TASK.to_string(),
    ]]
}

async fn run_cmd(args: &[String]) -> Result<()> {
    let mut cmd = tokio::process::Command::new(&args[0]);
    cmd.args(&args[1..]);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let out = cmd
        .output()
        .await
        .with_context(|| format!("{} konnte nicht gestartet werden", args[0]))?;
    if !out.status.success() {
        bail!(
            "{} {} fehlgeschlagen: {}",
            args[0],
            args.get(1).map_or("", String::as_str),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

impl Updater {
    /// Einstellungen kommen bei jedem Zugriff frisch aus der Datenbank-Sicht (Änderungen wirken sofort).
    pub fn new(hub: Arc<Hub>, data_dir: PathBuf) -> Result<Self> {
        Self::with_source(
            Box::new(move || Settings::from_snapshot(&hub.get())),
            data_dir,
        )
    }

    pub fn with_source(
        source: Box<dyn Fn() -> Settings + Send + Sync>,
        data_dir: PathBuf,
    ) -> Result<Self> {
        let env_num = |k: &str, d: u64| {
            std::env::var(k)
                .ok()
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(d)
        };
        Ok(Self {
            source,
            // Nur für Tests: Adresse der GitHub-API
            api: std::env::var("WINCACHE_UPDATE_API")
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "https://api.github.com".into())
                .trim_end_matches('/')
                .to_string(),
            first_check_secs: env_num("WINCACHE_UPDATE_FIRST_CHECK_SECS", 30),
            data_dir,
            result_dir: std::env::var_os("WINCACHE_UPDATE_RESULT_DIR")
                .map_or_else(|| PathBuf::from("/var/lib/wincache-update"), PathBuf::from),
            state: Mutex::default(),
            busy: AsyncMutex::new(()),
        })
    }

    fn updates_dir(&self) -> PathBuf {
        self.data_dir.join("updates")
    }

    pub fn settings(&self) -> Settings {
        (self.source)()
    }

    /// Nach geänderten Einstellungen: bisheriges Ergebnis verwerfen, damit die nächste Prüfung neu abfragt.
    pub fn settings_changed(&self) {
        let mut st = self.state.lock().unwrap();
        st.latest = None;
        st.last_error = None;
        st.checked_at = 0;
    }

    pub fn can_apply(&self) -> bool {
        if cfg!(windows) {
            return current_target() == Some(Target::Exe);
        }
        cfg!(target_os = "linux")
            && matches!(current_target(), Some(Target::Deb(_)))
            && helper_path().is_file()
    }

    // ----- Abfragen --------------------------------------------------------------

    fn get(&self, url: &str, s: &Settings, accept: &str) -> Result<reqwest::RequestBuilder> {
        // Pro Abfrage neu aufgebaut: ein inzwischen importiertes Zertifikat wirkt ohne Neustart
        let client = build_client(&s.proxy, &s.ca_pem)?;
        let mut rb = client
            .get(url)
            .header(reqwest::header::USER_AGENT, format!("wincache/{VERSION}"))
            .header(reqwest::header::ACCEPT, accept)
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(t) = &s.token {
            if !same_origin(&self.api, url) {
                bail!("Der Token wird nur an den API-Host gesendet; die Paket-URL liegt woanders");
            }
            rb = rb.bearer_auth(t);
        }
        Ok(rb)
    }

    /// Anfrage senden; bei einem Zertifikatsfehler zusätzlich die vom Server gesendete Kette abfragen und
    /// in die Fehlermeldung aufnehmen.
    async fn send(
        &self,
        rb: reqwest::RequestBuilder,
        s: &Settings,
        what: &'static str,
    ) -> Result<reqwest::Response> {
        let url = rb
            .try_clone()
            .and_then(|r| r.build().ok())
            .map(|r| r.url().clone());
        match rb.send().await {
            Ok(r) => Ok(r),
            Err(e) => {
                let mut err = anyhow::Error::new(e);
                if is_cert_error(&err) {
                    if let Some(note) = self.chain_note(url.as_ref(), s).await {
                        err = err.context(note);
                    }
                }
                Err(err.context(what))
            }
        }
    }

    async fn chain_note(&self, url: Option<&reqwest::Url>, s: &Settings) -> Option<String> {
        let url = url?;
        if url.scheme() != "https" {
            return None;
        }
        if !matches!(s.proxy.as_str(), "" | "direct") {
            return Some(
                "Das Zertifikat wurde nicht abgefragt, weil ein Proxy eingestellt ist".into(),
            );
        }
        let host = url.host_str()?;
        let port = url.port_or_known_default().unwrap_or(443);
        Some(match crate::certdiag::probe_chain(host, port).await {
            Ok(p) => crate::certdiag::describe_chain(&p),
            Err(e) => format!("Das gesendete Zertifikat ließ sich nicht abfragen ({e:#})"),
        })
    }

    async fn fetch_latest(&self, s: &Settings) -> Result<Found> {
        let api = &self.api;
        let url = if s.prereleases {
            format!("{api}/repos/{}/releases?per_page=30", s.repo)
        } else {
            format!("{api}/repos/{}/releases/latest", s.repo)
        };
        let resp = self
            .send(
                self.get(&url, s, "application/vnd.github+json")?
                    .timeout(Duration::from_secs(30)),
                s,
                "GitHub nicht erreichbar",
            )
            .await?;
        if !resp.status().is_success() {
            return Err(http_error(resp.status(), "Release-Abfrage"));
        }
        let body = read_limited(resp, MAX_JSON_BYTES).await?;
        let releases: Vec<GhRelease> = if s.prereleases {
            serde_json::from_slice(&body).context("Antwort von GitHub nicht lesbar")?
        } else {
            vec![serde_json::from_slice(&body).context("Antwort von GitHub nicht lesbar")?]
        };

        let best = releases
            .into_iter()
            .filter(|r| !r.draft && (s.prereleases || !r.prerelease))
            .filter_map(|r| parse_version(&r.tag_name).map(|v| (v, r)))
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, r)| r)
            .ok_or_else(|| {
                anyhow!(
                    "Im Repository {} ist noch kein passendes Release veröffentlicht",
                    s.repo
                )
            })?;

        let target = current_target();
        let asset = target.and_then(|t| pick_asset(&best.assets, t)).cloned();
        let sums = best.assets.iter().find(|a| a.name == "SHA256SUMS").cloned();
        let sig = best.assets.iter().find(|a| a.name == SIG_ASSET).cloned();
        let mut notes = best.body.clone().unwrap_or_default();
        if notes.chars().count() > 4000 {
            notes = notes.chars().take(4000).collect::<String>() + " …";
        }
        let latest = Latest {
            version: best.tag_name.trim_start_matches(['v', 'V']).to_string(),
            tag: best.tag_name.clone(),
            title: best.name.clone().filter(|n| !n.is_empty()),
            url: best.html_url.clone(),
            published_at: best.published_at.clone(),
            prerelease: best.prerelease,
            notes,
            asset: asset.as_ref().map(|a| a.name.clone()),
            asset_size: asset.as_ref().map(|a| a.size),
            has_checksums: sums.is_some(),
            has_signature: sig.is_some(),
        };
        Ok(Found {
            latest,
            asset,
            sums,
            sig,
        })
    }

    /// Nach einem neueren Release suchen. Zu häufige manuelle Aufrufe liefern das letzte Ergebnis.
    pub async fn check(&self, manual: bool) -> Result<()> {
        if manual {
            let st = self.state.lock().unwrap();
            if st.latest.is_some()
                && now_secs().saturating_sub(st.checked_at) < MANUAL_CHECK_MIN_SECS
            {
                return Ok(());
            }
        }
        let _g = self
            .busy
            .try_lock()
            .map_err(|_| anyhow!("Es läuft bereits eine Update-Aktion"))?;
        self.set_status(Status::Checking, None);
        let s = self.settings();
        let res = self.fetch_latest(&s).await;
        let mut st = self.state.lock().unwrap();
        st.status = Status::Idle;
        st.checked_at = now_secs();
        match res {
            Ok(f) => {
                st.latest = Some(f.latest);
                st.last_error = None;
                Ok(())
            }
            Err(e) => {
                st.last_error = Some(describe_error(&e));
                Err(e)
            }
        }
    }

    fn set_status(&self, status: Status, message: Option<String>) {
        let mut st = self.state.lock().unwrap();
        st.status = status;
        st.status_since = now_secs();
        st.message = message;
    }

    // ----- Download und Installation --------------------------------------------

    async fn fetch_small(
        &self,
        s: &Settings,
        a: &GhAsset,
        max: usize,
        what: (&'static str, &'static str),
    ) -> Result<Vec<u8>> {
        let resp = self
            .send(
                self.asset_request(s, a)?.timeout(Duration::from_secs(60)),
                s,
                what.0,
            )
            .await?;
        if !resp.status().is_success() {
            return Err(http_error(resp.status(), what.1));
        }
        read_limited(resp, max).await
    }

    /// Mit Token über die API-URL (funktioniert auch bei privaten Repositories),
    /// ohne Token über die öffentliche Download-URL (zählt nicht gegen das API-Limit).
    fn asset_request(&self, s: &Settings, a: &GhAsset) -> Result<reqwest::RequestBuilder> {
        match (&s.token, &a.browser_download_url) {
            (None, Some(public)) => self.get(public, s, "application/octet-stream"),
            _ => self.get(&a.url, s, "application/octet-stream"),
        }
    }

    async fn download(&self, s: &Settings, a: &GhAsset, dest: &Path) -> Result<String> {
        if a.size > MAX_PACKAGE_BYTES {
            bail!("Paket ist mit {} MiB zu groß", a.size / 1024 / 1024);
        }
        let resp = self
            .send(self.asset_request(s, a)?, s, "Download fehlgeschlagen")
            .await?;
        if !resp.status().is_success() {
            return Err(http_error(resp.status(), "Paket-Download"));
        }
        let mut file = fs::File::create(dest)
            .await
            .with_context(|| format!("{} nicht beschreibbar", dest.display()))?;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("Download unterbrochen")?;
            total += chunk.len() as u64;
            if total > MAX_PACKAGE_BYTES {
                bail!("Download überschreitet die erlaubte Größe");
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        if a.size > 0 && total != a.size {
            bail!("Download unvollständig ({total} von {} Bytes)", a.size);
        }
        Ok(hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    }

    /// Neuestes Release laden, prüfen und zur Installation übergeben. Gibt eine Meldung zurück.
    pub async fn install(&self) -> Result<String> {
        if self.settings().notify_only {
            bail!("Installation ist abgeschaltet (Einstellung „Nur benachrichtigen“)");
        }
        if !self.can_apply() {
            bail!("Automatische Installation gibt es nur mit dem .deb-Paket (Linux) bzw. dem Windows-Installer");
        }
        let _g = self
            .busy
            .try_lock()
            .map_err(|_| anyhow!("Es läuft bereits eine Update-Aktion"))?;
        let res = self.install_inner().await;
        let mut st = self.state.lock().unwrap();
        if res.is_err() && matches!(st.status, Status::Checking | Status::Downloading) {
            st.status = Status::Idle;
            st.message = None;
        }
        match &res {
            Ok(_) => st.last_error = None,
            Err(e) => st.last_error = Some(describe_error(e)),
        }
        res
    }

    async fn install_inner(&self) -> Result<String> {
        let s = self.settings();
        self.set_status(Status::Checking, None);
        let found = self.fetch_latest(&s).await?;
        {
            let mut st = self.state.lock().unwrap();
            st.latest = Some(found.latest.clone());
            st.checked_at = now_secs();
        }
        if !is_newer(&found.latest.version, VERSION) {
            bail!("WinCache ist bereits auf dem neuesten Stand ({VERSION})");
        }
        let asset = found.asset.ok_or_else(|| {
            anyhow!(
                "Das Release {} enthält kein Paket für dieses System",
                found.latest.tag
            )
        })?;
        let sums = found.sums.ok_or_else(|| {
            anyhow!("Das Release enthält keine SHA256SUMS – Installation aus Sicherheitsgründen abgelehnt")
        })?;
        let sums_bytes = self
            .fetch_small(
                &s,
                &sums,
                MAX_SUMS_BYTES,
                (
                    "Prüfsummen konnten nicht geladen werden",
                    "Prüfsummen-Download",
                ),
            )
            .await?;
        if !s.pubkey_pem.trim().is_empty() {
            let sig = found.sig.ok_or_else(|| {
                anyhow!("Das Release enthält keine Signatur ({SIG_ASSET}) – Installation abgelehnt, da ein Signaturschlüssel hinterlegt ist")
            })?;
            let sig_bytes = self
                .fetch_small(
                    &s,
                    &sig,
                    4096,
                    ("Signatur konnte nicht geladen werden", "Signatur-Download"),
                )
                .await?;
            verify_signature(&s.pubkey_pem, &sums_bytes, &sig_bytes).map_err(|e| {
                anyhow!("{e} – Installation abgelehnt (Signatur passt nicht zum hinterlegten Schlüssel)")
            })?;
        }
        let sums_text = String::from_utf8_lossy(&sums_bytes).into_owned();
        let expected = parse_sums(&sums_text, &asset.name)
            .ok_or_else(|| anyhow!("Für {} steht keine Prüfsumme in SHA256SUMS", asset.name))?;

        self.set_status(
            Status::Downloading,
            Some(format!(
                "Lade {} ({} MiB) …",
                asset.name,
                asset.size / 1024 / 1024
            )),
        );
        let dir = self.updates_dir();
        fs::create_dir_all(&dir).await?;
        clean_updates_dir(&dir).await;
        let part = dir.join("download.part");
        let got = match self.download(&s, &asset, &part).await {
            Ok(h) => h,
            Err(e) => {
                let _ = fs::remove_file(&part).await;
                return Err(e);
            }
        };
        if got != expected {
            let _ = fs::remove_file(&part).await;
            bail!("Prüfsumme stimmt nicht überein – Paket verworfen");
        }

        let marker = Marker {
            target: found.latest.version.clone(),
            started: now_secs(),
        };
        fs::write(dir.join("last.json"), serde_json::to_vec(&marker)?).await?;
        let _ = fs::remove_file(dir.join("result.txt")).await;

        if cfg!(windows) {
            let setup = dir.join("setup.exe");
            fs::rename(&part, &setup).await?;
            for c in &windows_update_commands() {
                run_cmd(c).await?;
            }
        } else {
            fs::rename(&part, dir.join("pending.deb")).await?;
        }
        let msg = format!(
            "Update auf {} übergeben – WinCache wird gleich neu gestartet",
            found.latest.version
        );
        self.set_status(Status::Installing, Some(msg.clone()));
        tracing::info!("{msg}");
        Ok(msg)
    }

    // ----- Start und Hintergrund --------------------------------------------------

    /// Reste früherer Updates aufräumen und das Ergebnis des letzten Updates auswerten.
    pub async fn on_start(&self) {
        let dir = self.updates_dir();
        if cfg!(windows) {
            let _ = fs::remove_file(dir.join("setup.exe")).await;
        }
        let _ = fs::remove_file(dir.join("download.part")).await;

        let Ok(raw) = fs::read(dir.join("last.json")).await else {
            return;
        };
        let _ = fs::remove_file(dir.join("last.json")).await;
        let Ok(m) = serde_json::from_slice::<Marker>(&raw) else {
            return;
        };
        let detail = self.helper_result(&m.target).await;

        let ok = !is_newer(&m.target, VERSION);
        let message =
            if ok {
                format!("Update auf {} wurde installiert", m.target)
            } else if !detail.trim().is_empty() {
                format!("Update auf {} fehlgeschlagen: {}", m.target, detail.trim())
            } else {
                format!(
                "Update auf {} wurde nicht übernommen (läuft noch {VERSION}); Protokoll siehe {}",
                m.target,
                if cfg!(windows) { "updates\\update.log" } else { "journalctl -u wincache-update" }
            )
            };
        if ok {
            tracing::info!("{message}");
        } else {
            tracing::warn!("{message}");
        }
        self.state.lock().unwrap().last_result = Some(LastResult {
            target: m.target,
            ok,
            message,
            at: now_secs(),
        });
    }

    /// Meldung des root-Helfers (`<status>\t<deb-version>\t<text>`), falls sie zu diesem Update gehört.
    async fn helper_result(&self, target: &str) -> String {
        let Ok(raw) = fs::read_to_string(self.result_dir.join("result.txt")).await else {
            return String::new();
        };
        let mut f = raw.trim_end().splitn(3, '\t');
        let (_status, ver, text) = (f.next(), f.next().unwrap_or(""), f.next().unwrap_or(""));
        if ver.replace('~', "-") == target {
            text.to_string()
        } else {
            String::new()
        }
    }

    /// Regelmäßig nach Updates suchen, bei `auto` auch installieren. Intervall und Schalter gelten live.
    pub async fn run_scheduler(self: std::sync::Arc<Self>) {
        tokio::time::sleep(Duration::from_secs(self.first_check_secs)).await;
        let mut last_run = 0u64;
        loop {
            let s = self.settings();
            let due = s.check_hours > 0
                && now_secs().saturating_sub(last_run) >= s.check_hours.saturating_mul(3600);
            if due {
                last_run = now_secs();
                match self.check(false).await {
                    Ok(()) => {
                        let available = self
                            .state
                            .lock()
                            .unwrap()
                            .latest
                            .as_ref()
                            .is_some_and(|l| is_newer(&l.version, VERSION));
                        let s = self.settings();
                        if s.auto && available && !s.notify_only && self.can_apply() {
                            tracing::info!("Neue Version gefunden, installiere automatisch …");
                            if let Err(e) = self.install().await {
                                tracing::warn!(
                                    "Automatisches Update fehlgeschlagen: {}",
                                    describe_error(&e)
                                );
                            }
                        }
                    }
                    Err(e) => tracing::warn!("Update-Prüfung: {}", describe_error(&e)),
                }
            }
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    }

    // ----- Anzeige ------------------------------------------------------------------

    pub fn view(&self) -> serde_json::Value {
        let s = self.settings();
        let mut st = self.state.lock().unwrap();
        if st.status == Status::Installing
            && now_secs().saturating_sub(st.status_since) > INSTALL_TIMEOUT_SECS
        {
            st.status = Status::Idle;
            st.message = None;
            st.last_error =
                Some("Die Installation hat sich nicht zurückgemeldet – Protokoll prüfen".into());
        }
        let available = st
            .latest
            .as_ref()
            .is_some_and(|l| is_newer(&l.version, VERSION));
        json!({
            "current": VERSION,
            "repo": s.repo,
            "token_set": s.token.is_some(),
            "prereleases": s.prereleases,
            "auto": s.auto,
            "proxy": mask_proxy(&s.proxy).0,
            "proxy_has_credentials": mask_proxy(&s.proxy).1,
            "api": self.api,
            "notify_only": s.notify_only,
            "check_hours": s.check_hours,
            "signature_required": !s.pubkey_pem.trim().is_empty(),
            "signature_method": parse_pubkey(&s.pubkey_pem).ok().map(|(k, _)| k.name()),
            "ca_count": crate::settings::count_pem_certs(&s.ca_pem).unwrap_or(0),
            "can_install": !s.notify_only && self.can_apply(),
            "package": match current_target() {
                Some(Target::Deb(_)) => "deb",
                Some(Target::Exe) => "exe",
                None => "none",
            },
            "status": st.status,
            "message": st.message,
            "checked_at": st.checked_at,
            "last_error": st.last_error,
            "update_available": available,
            "latest": st.latest,
            "last_result": st.last_result,
        })
    }
}

/// Alte Download-/Paketdateien entfernen (Marker und Protokolle bleiben).
async fn clean_updates_dir(dir: &Path) {
    if let Ok(mut rd) = fs::read_dir(dir).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if name.ends_with(".part") || name.ends_with(".deb") || name.ends_with(".exe") {
                let _ = fs::remove_file(e.path()).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_ordering() {
        assert!(is_newer("0.1.10", "0.1.9"));
        assert!(is_newer("v1.0.0", "0.9.99"));
        assert!(!is_newer("0.1.9", "0.1.9"));
        assert!(!is_newer("0.1.8", "0.1.9"));
        // Vorabversion ist älter als die Release-Version, aber neuer als die davor
        assert!(is_newer("0.1.9", "0.1.9-dev"));
        assert!(!is_newer("0.1.9-dev", "0.1.9"));
        assert!(is_newer("0.1.10-dev", "0.1.9"));
        assert!(is_newer("0.1.9-beta.2", "0.1.9-beta.1"));
        assert!(is_newer("0.1.9-beta.11", "0.1.9-beta.2"));
        assert!(is_newer("1.0", "0.9.9"));
        assert!(!is_newer("1.0", "1.0.0"));
        assert!(!is_newer("abc", "0.1.0"));
        assert!(!is_newer("0.1.1", "abc"));
        assert!(is_newer("0.1.1+build5", "0.1.0"));
    }

    #[test]
    fn repo_normalizing() {
        assert_eq!(
            normalize_repo("Wolken-Group/WinCache").unwrap(),
            "Wolken-Group/WinCache"
        );
        assert_eq!(
            normalize_repo(" https://github.com/Wolken-Group/WinCache.git ").unwrap(),
            "Wolken-Group/WinCache"
        );
        assert_eq!(normalize_repo("github.com/a/b/").unwrap(), "a/b");
        for bad in [
            "",
            "a",
            "a/b/c",
            "a/",
            "/b",
            "a/b c",
            "../x",
            "a/..",
            "a/b?x=1",
            "https://evil.example/a/b",
            "a/b#c",
        ] {
            assert!(
                normalize_repo(bad).is_err(),
                "{bad:?} muss abgelehnt werden"
            );
        }
    }

    #[test]
    fn token_validation() {
        assert!(validate_token("ghp_abcDEF123").is_ok());
        assert!(validate_token("").is_ok());
        assert!(validate_token("a b").is_err());
        assert!(validate_token("a\nb").is_err());
        assert!(validate_token(&"x".repeat(300)).is_err());
    }

    fn asset(name: &str) -> GhAsset {
        GhAsset {
            name: name.into(),
            size: 1,
            url: format!("https://api/{name}"),
            browser_download_url: None,
        }
    }

    #[test]
    fn asset_selection() {
        let all = vec![
            asset("SHA256SUMS"),
            asset("WinCache-Setup-0.1.5.exe"),
            asset("wincache_0.1.5_arm64.deb"),
            asset("wincache_0.1.5_amd64.deb"),
        ];
        assert_eq!(
            pick_asset(&all, Target::Deb("amd64")).unwrap().name,
            "wincache_0.1.5_amd64.deb"
        );
        assert_eq!(
            pick_asset(&all, Target::Deb("arm64")).unwrap().name,
            "wincache_0.1.5_arm64.deb"
        );
        assert_eq!(
            pick_asset(&all, Target::Exe).unwrap().name,
            "WinCache-Setup-0.1.5.exe"
        );
        assert!(pick_asset(&all[..2], Target::Deb("amd64")).is_none());
    }

    #[test]
    fn checksum_parsing() {
        let h = "a".repeat(64);
        let text = format!(
            "{h}  wincache_1_amd64.deb\n{}  *WinCache-Setup-1.exe\nkaputt\n",
            "B".repeat(64)
        );
        assert_eq!(parse_sums(&text, "wincache_1_amd64.deb").unwrap(), h);
        assert_eq!(
            parse_sums(&text, "WinCache-Setup-1.exe").unwrap(),
            "b".repeat(64)
        );
        assert!(parse_sums(&text, "andere.deb").is_none());
        assert!(
            parse_sums("abc  datei", "datei").is_none(),
            "zu kurzer Hash"
        );
    }

    const TEST_PUB: &str = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAuzHIv6X9ASTnTe1ybyVQZNB56O2SZU/1AIkwXSfeQwc=\n-----END PUBLIC KEY-----\n";
    const TEST_SIG_B64: &str =
        "hmd+j3t2yc7AVH0XzPS/ziMKJ68a/TUxz78sO5N+Gse/Wi8sZ1NVloXkfHrwmeQf8VNUgZewh+LGa3xth8VECQ==";

    const RSA_PUB: &str = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA9VgdATQIZ/K8fNkr3WRM\nMWg1CbTJpMetmWoahxCDlGMFl3Uuhr/UORHfsNaCGmeYh5vrwxJNQaJWGZHpG8LO\n6FNEDQzdvmhIelrawWk9VkBxk+HswiwbR9ae7dSpXKp0pRvHdEKpIQyYovlgsmpg\noL5xhcKtF6Bn+Eiq9a0HNTKdDdN90OlEN+d0tl/eNHgQG5SK7W9ADVtJUUJxym8y\nEnXugCNNxXpqlEiyuBOeok3fWQSjDxo4kg4NaWGjebtUtwKiwt1Fpi1/6kRYN1a7\n06KkpCtmHWtYLroQx0FFI8B3YduIN1kEfKNrZjLzYpi5sN/UYop/IYKb1qKW/cCu\nzQIDAQAB\n-----END PUBLIC KEY-----\n";
    const RSA1_PUB: &str = "-----BEGIN RSA PUBLIC KEY-----\nMIIBCgKCAQEA9VgdATQIZ/K8fNkr3WRMMWg1CbTJpMetmWoahxCDlGMFl3Uuhr/U\nORHfsNaCGmeYh5vrwxJNQaJWGZHpG8LO6FNEDQzdvmhIelrawWk9VkBxk+Hswiwb\nR9ae7dSpXKp0pRvHdEKpIQyYovlgsmpgoL5xhcKtF6Bn+Eiq9a0HNTKdDdN90OlE\nN+d0tl/eNHgQG5SK7W9ADVtJUUJxym8yEnXugCNNxXpqlEiyuBOeok3fWQSjDxo4\nkg4NaWGjebtUtwKiwt1Fpi1/6kRYN1a706KkpCtmHWtYLroQx0FFI8B3YduIN1kE\nfKNrZjLzYpi5sN/UYop/IYKb1qKW/cCuzQIDAQAB\n-----END RSA PUBLIC KEY-----\n";
    const RSA_SIG: &str = "uUirVBjVgduAw0+Ly6UT2Qg+IsefB0ue+/iXL4xPJCv3BzZSfiytbEA5JlfKa9p0lInd8oD7XqsyBOZozAfK1lFULO6boc4+BaVqopInwrY23kBCTmqf3LZzEiY2gpUzW7PDmwfBle3dLK7szTTM8Xs+/knzF9ujvrPIc/0XVsmZkm/jwwA1uoRwDUuMpI9HK7avVRQlEQ0JsophuYklwVX0udJNP64pTzfL6QzYHYOHlOnypDLbe6z7K0Diiap/wnlNcNLh+dG+cjiM1ruC66dyW2kfhKLZUe6XkkVRYD/f6sJmS4QU+lj7Qdwi55p16YjJURQChspkfoD8S6cFOw==";
    const EC256_PUB: &str = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGm2JMOj64hOQU0pJ5qW4T/DZfkcB\n5R6csuDQnrQ7gxnfHwsYC4wM83kXcSpXdVPS04Dbm4qZlYbro/oQOo6iAw==\n-----END PUBLIC KEY-----\n";
    const EC256_SIG: &str = "MEUCIHi9UYSrHKjowKn2L4CNadEPnHLsWfmu+RUoYm7OpiMUAiEAyaiyDYWcY0NrZRVLdL1QEvCgtTSSb4DateFrKY5VZRY=";
    const EC384_PUB: &str = "-----BEGIN PUBLIC KEY-----\nMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE2JowWJ44tQa7Gtv0LAUWjc3lAN8VaNw3\nbgbg7BKlyTZi5jC/WuKRrElVZlxNCvqt17kwvsuG/tv055reNEpBq7kDlCt8k2Y/\nIHWPAKBoI1NB0KfrvO4WoORBA1ruT4tG\n-----END PUBLIC KEY-----\n";
    const EC384_SIG: &str = "MGYCMQCI/UDh/AZnR0eFikSu4UNjSR15GHPRNMPIndUpTN66mJNC6umuoufoX3MHpWBMqFwCMQDIyrLZdsAJW3r4JD01qo7X9iRgBNAF59tHooHWDonwTD842oO2+IYkpFDhVkcxDpc=";
    const SMALL_RSA_PUB: &str = "-----BEGIN PUBLIC KEY-----\nMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDcUlJ46oVv6olf6ihwjDUlvqhK\nskcFXrFKVRlYo/kjFVw8JBw9r0RN2p/latN+WIJv3XDL2Fda63OXjQ/SGYW2l0r1\nS4Aq0wssKK4tTtr6ewwTG2mYuwuJ60X5xHjmG7mGSYYop36nw6Y9WZ2elKaRS3Hd\n/BMeWSP3v5hXFYSJqQIDAQAB\n-----END PUBLIC KEY-----\n";
    const SECP256K1_PUB: &str = "-----BEGIN PUBLIC KEY-----\nMFYwEAYHKoZIzj0CAQYFK4EEAAoDQgAEQLe/PeTLdehhlfxOXWgW8pSw1LiWp9CF\nxzhdKZ3hicTTq7ftoJWn23tojYCqeRzyKV1N7ijJKWr21PhiscVUKA==\n-----END PUBLIC KEY-----\n";

    #[test]
    fn signature_verification() {
        assert!(parse_pubkey(TEST_PUB).is_ok());
        assert!(verify_signature(TEST_PUB, b"hallo\n", TEST_SIG_B64.as_bytes()).is_ok());
        let with_nl = format!("{TEST_SIG_B64}\n");
        assert!(verify_signature(TEST_PUB, b"hallo\n", with_nl.as_bytes()).is_ok());
        use base64::Engine;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(TEST_SIG_B64)
            .unwrap();
        assert!(verify_signature(TEST_PUB, b"hallo\n", &raw).is_ok());
        assert!(verify_signature(TEST_PUB, b"hallo", TEST_SIG_B64.as_bytes()).is_err());
        assert!(verify_signature(TEST_PUB, b"hallo\n", b"").is_err());
        let mut bad = raw.clone();
        bad[0] ^= 1;
        assert!(verify_signature(TEST_PUB, b"hallo\n", &bad).is_err());
    }

    #[test]
    fn signature_methods_follow_key_type() {
        for (pem, kind, sig) in [
            (RSA_PUB, KeyKind::Rsa, RSA_SIG),
            (RSA1_PUB, KeyKind::Rsa, RSA_SIG),
            (EC256_PUB, KeyKind::EcP256, EC256_SIG),
            (EC384_PUB, KeyKind::EcP384, EC384_SIG),
            (TEST_PUB, KeyKind::Ed25519, TEST_SIG_B64),
        ] {
            assert_eq!(parse_pubkey(pem).unwrap().0, kind);
            assert!(
                verify_signature(pem, b"hallo\n", sig.as_bytes()).is_ok(),
                "{kind:?}"
            );
            assert!(
                verify_signature(pem, b"hallo", sig.as_bytes()).is_err(),
                "{kind:?}"
            );
        }
        // Signatur einer anderen Schlüsselart passt nicht
        assert!(verify_signature(RSA_PUB, b"hallo\n", EC256_SIG.as_bytes()).is_err());
        assert!(verify_signature(EC256_PUB, b"hallo\n", EC384_SIG.as_bytes()).is_err());
        assert!(verify_signature(EC384_PUB, b"hallo\n", EC256_SIG.as_bytes()).is_err());
    }

    #[test]
    fn pubkey_validation() {
        assert!(parse_pubkey("").is_err());
        assert!(parse_pubkey("kein pem").is_err());
        assert!(
            parse_pubkey("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").is_err()
        );
        assert!(
            parse_pubkey("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n").is_err()
        );
        assert!(parse_pubkey(&format!("{TEST_PUB}{TEST_PUB}")).is_err());
        assert!(parse_pubkey(SMALL_RSA_PUB).is_err(), "RSA unter 2048 Bit");
        assert!(
            parse_pubkey(SECP256K1_PUB).is_err(),
            "nicht unterstützte Kurve"
        );
    }

    #[test]
    fn token_only_goes_to_api_origin() {
        assert!(same_origin(
            "https://api.github.com",
            "https://api.github.com/repos/x"
        ));
        assert!(!same_origin(
            "https://api.github.com",
            "https://evil.example/x"
        ));
        assert!(!same_origin(
            "https://api.github.com",
            "http://api.github.com/x"
        ));
        assert!(!same_origin(
            "https://api.github.com",
            "https://api.github.com:8443/x"
        ));
    }

    fn test_settings() -> Settings {
        Settings {
            repo: "Org/Repo".into(),
            token: None,
            prereleases: false,
            auto: false,
            proxy: String::new(),
            ca_pem: String::new(),
            pubkey_pem: String::new(),
            notify_only: false,
            check_hours: 6,
        }
    }

    fn test_updater(name: &str) -> (Updater, PathBuf) {
        let dir = std::env::temp_dir().join(format!("wincache-upd-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("updates")).unwrap();
        (
            Updater::with_source(Box::new(test_settings), dir.clone()).unwrap(),
            dir,
        )
    }

    #[tokio::test]
    async fn marker_reports_success_and_failure() {
        let (mut u, dir) = test_updater("marker");
        let up = dir.join("updates");
        let write = |target: &str| {
            std::fs::write(
                up.join("last.json"),
                format!(r#"{{"target":"{target}","started":1}}"#),
            )
            .unwrap();
        };

        u.result_dir = dir.join("result");
        std::fs::create_dir_all(&u.result_dir).unwrap();
        write(VERSION);
        u.on_start().await;
        let r = u.state.lock().unwrap().last_result.clone().unwrap();
        assert!(r.ok && r.message.contains("installiert"), "{r:?}");
        assert!(!up.join("last.json").exists());

        let helper = |ver: &str| {
            std::fs::write(
                u.result_dir.join("result.txt"),
                format!("fail\t{ver}\tdpkg: Abhängigkeitsproblem\n"),
            )
            .unwrap();
        };
        write("999.0.0");
        helper("999.0.0");
        u.on_start().await;
        let r = u.state.lock().unwrap().last_result.clone().unwrap();
        assert!(
            !r.ok && r.message.contains("dpkg: Abhängigkeitsproblem"),
            "{r:?}"
        );

        // Ergebnis eines anderen Updates (alte Datei) wird ignoriert; Vorabversion: ~ entspricht -
        write("999.0.0");
        helper("998.0.0");
        u.on_start().await;
        let r = u.state.lock().unwrap().last_result.clone().unwrap();
        assert!(
            !r.ok && !r.message.contains("Abhängigkeitsproblem"),
            "{r:?}"
        );
        write("999.0.0-dev");
        helper("999.0.0~dev");
        u.on_start().await;
        let r = u.state.lock().unwrap().last_result.clone().unwrap();
        assert!(r.message.contains("Abhängigkeitsproblem"), "{r:?}");

        std::fs::write(up.join("last.json"), "kaputt").unwrap();
        u.on_start().await; // darf nicht abstürzen
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_values_are_normalized_and_masked() {
        assert_eq!(normalize_proxy("").unwrap(), "");
        assert_eq!(normalize_proxy(" Direkt ").unwrap(), "direct");
        assert_eq!(normalize_proxy("p:8080").unwrap(), "http://p:8080");
        assert_eq!(
            normalize_proxy("https://u:p@px.example:3128/").unwrap(),
            "https://u:p@px.example:3128"
        );
        for bad in ["ftp://p:1", "http://", "http://a b", "socks5://p:1"] {
            assert!(normalize_proxy(bad).is_err(), "{bad}");
        }
        assert_eq!(
            mask_proxy("http://u:geheim@px:1"),
            ("http://***@px:1".to_string(), true)
        );
        assert_eq!(
            mask_proxy("http://px:1"),
            ("http://px:1".to_string(), false)
        );
    }

    #[test]
    fn settings_come_from_the_source_and_view_hides_secrets() {
        let dir = std::env::temp_dir().join(format!("wincache-upd-{}-src", std::process::id()));
        let cur = Arc::new(Mutex::new(test_settings()));
        let c2 = cur.clone();
        let u = Updater::with_source(Box::new(move || c2.lock().unwrap().clone()), dir).unwrap();
        assert_eq!(u.settings().repo, "Org/Repo");
        {
            let mut c = cur.lock().unwrap();
            c.repo = "Foo/Bar".into();
            c.token = Some("abc123".into());
            c.proxy = "http://u:geheim@px:1".into();
            c.notify_only = true;
        }
        let s = u.settings();
        assert_eq!(
            (s.repo.as_str(), s.token.as_deref()),
            ("Foo/Bar", Some("abc123"))
        );
        let v = u.view();
        let txt = v.to_string();
        assert!(!txt.contains("abc123") && !txt.contains("geheim"), "{txt}");
        assert_eq!(v["token_set"], true);
        assert_eq!(v["proxy"], "http://***@px:1");
        assert_eq!(v["notify_only"], true);
        assert_eq!(v["can_install"], false);
    }

    #[test]
    fn extra_roots_are_validated() {
        assert!(build_client("", "").is_ok());
        assert!(build_client("", "kein Zertifikat").is_err());
        let l = crate::tls::generate_self_signed(&["ca.example".into()], 30).unwrap();
        let mut pem = String::new();
        for der in &l.chain {
            use base64::Engine;
            pem.push_str("-----BEGIN CERTIFICATE-----\n");
            pem.push_str(&base64::engine::general_purpose::STANDARD.encode(der));
            pem.push_str("\n-----END CERTIFICATE-----\n");
        }
        assert!(build_client("", &pem).is_ok());
        assert!(build_client("direct", &pem).is_ok());
        assert!(build_client("::kaputt", "").is_err());
    }

    #[test]
    fn windows_commands() {
        let cmds = windows_update_commands();
        assert_eq!(cmds, [["schtasks", "/Run", "/TN", "WinCacheUpdate"]]);
        // Der Dienst legt keine Aufgaben mit erhöhten Rechten selbst an.
        assert!(cmds
            .iter()
            .flatten()
            .all(|a| a != "/Create" && a != "SYSTEM"));
    }
}

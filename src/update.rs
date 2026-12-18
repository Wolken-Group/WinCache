//! Selbst-Update über GitHub-Releases.
//!
//! Ablauf: neuestes Release abfragen → passendes Paket wählen (.deb bzw. Windows-Installer) →
//! SHA-256 gegen die veröffentlichte `SHA256SUMS` prüfen → Paket übergeben.
//! Linux: Datei `<data-dir>/updates/pending.deb`, ein root-Dienst (systemd path unit) installiert sie.
//! Windows: einmalige Aufgabe "WinCacheUpdate" (SYSTEM) startet den Inno-Setup-Installer.

use crate::{
    config::{Config, VERSION},
    stats::now_secs,
};
use anyhow::{anyhow, bail, Context, Result};
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    path::{Path, PathBuf},
    sync::Mutex,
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
    std::env::var_os("WINCACHE_APPLY_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/lib/wincache/apply-update"))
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

#[derive(Clone, Debug)]
pub struct Settings {
    pub repo: String,
    pub token: Option<String>,
    pub prereleases: bool,
    pub auto: bool,
    /// Leer = Einstellungen des Systems (HTTPS_PROXY u. a.), `direct` = ohne Proxy, sonst eine Proxy-URL.
    pub proxy: String,
}

/// Was im Web-Interface geändert wurde (settings.json im Datenverzeichnis); überschreibt die Konfiguration.
#[derive(Serialize, Deserialize, Default, Debug)]
struct Persisted {
    repo: Option<String>,
    token: Option<String>,
    prereleases: Option<bool>,
    auto: Option<bool>,
    proxy: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
pub struct SettingsReq {
    pub repo: Option<String>,
    /// Leerer Text entfernt den Token.
    pub token: Option<String>,
    pub prereleases: Option<bool>,
    pub auto: Option<bool>,
    /// Leerer Text = Systemeinstellung, `direct` = ohne Proxy, sonst Proxy-URL (http://host:port).
    pub proxy: Option<String>,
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

fn build_client(proxy: &str) -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(60));
    match proxy {
        "" => {}
        "direct" => b = b.no_proxy(),
        url => b = b.proxy(reqwest::Proxy::all(url).context("Proxy-Adresse nicht verwendbar")?),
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

fn validate_token(t: &str) -> Result<()> {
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
}

pub struct Updater {
    api: String,
    lock: bool,
    notify_only: bool,
    check_hours: u64,
    first_check_secs: u64,
    data_dir: PathBuf,
    /// Hier legt der root-Helfer (Linux) das Ergebnis der Installation ab.
    result_dir: PathBuf,
    client: Mutex<reqwest::Client>,
    settings: Mutex<Settings>,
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

/// Befehle, die unter Windows den Installer als einmalige SYSTEM-Aufgabe starten.
/// Reine Funktion, damit sie ohne Windows testbar ist.
pub fn windows_update_commands(installer: &Path, log: &Path) -> Result<Vec<Vec<String>>> {
    let q = |p: &Path| {
        let s = p.display().to_string();
        if s.contains(' ') {
            format!("\"{s}\"")
        } else {
            s
        }
    };
    let tr = format!(
        "{} /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /LOG={}",
        q(installer),
        q(log)
    );
    if tr.len() > 250 {
        bail!("Pfad des Datenverzeichnisses ist zu lang für die Aufgabenplanung (/TR max. 261 Zeichen)");
    }
    let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut create = v(&["schtasks", "/Create", "/TN", WINDOWS_TASK, "/TR"]);
    create.push(tr);
    create.extend(v(&[
        "/SC", "ONCE", "/ST", "00:00", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F",
    ]));
    Ok(vec![create, v(&["schtasks", "/Run", "/TN", WINDOWS_TASK])])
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
            args.get(1).map(String::as_str).unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

impl Updater {
    pub fn new(cfg: &Config) -> Result<Self> {
        let proxy =
            normalize_proxy(cfg.update_proxy.as_deref().unwrap_or("")).context("update-proxy")?;
        let client = build_client(&proxy)?;
        let base = Settings {
            repo: cfg.update_repo.clone(),
            token: cfg.update_token.clone().filter(|t| !t.is_empty()),
            prereleases: cfg.update_prereleases,
            auto: cfg.update_auto,
            proxy,
        };
        let u = Self {
            api: cfg.update_api.trim_end_matches('/').to_string(),
            lock: cfg.update_lock,
            notify_only: cfg.update_notify_only,
            check_hours: cfg.update_check_hours,
            first_check_secs: cfg.update_first_check_secs,
            data_dir: cfg.data_dir.clone(),
            result_dir: std::env::var_os("WINCACHE_UPDATE_RESULT_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/var/lib/wincache-update")),
            client: Mutex::new(client),
            settings: Mutex::new(base),
            state: Mutex::default(),
            busy: AsyncMutex::new(()),
        };
        u.apply_persisted();
        Ok(u)
    }

    fn settings_path(&self) -> PathBuf {
        self.data_dir.join("settings.json")
    }

    fn updates_dir(&self) -> PathBuf {
        self.data_dir.join("updates")
    }

    fn load_persisted(&self) -> Persisted {
        std::fs::read(self.settings_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn apply_persisted(&self) {
        let p = self.load_persisted();
        let mut s = self.settings.lock().unwrap();
        if let Some(r) = p.repo.as_deref().and_then(|r| normalize_repo(r).ok()) {
            s.repo = r;
        }
        if let Some(t) = p.token {
            s.token = Some(t).filter(|t| !t.is_empty());
        }
        if let Some(v) = p.prereleases {
            s.prereleases = v;
        }
        if let Some(v) = p.auto {
            s.auto = v;
        }
        if let Some(px) = p.proxy.as_deref().and_then(|x| normalize_proxy(x).ok()) {
            if let Ok(c) = build_client(&px) {
                *self.client.lock().unwrap() = c;
                s.proxy = px;
            }
        }
    }

    fn save_persisted(&self, p: &Persisted) -> Result<()> {
        std::fs::create_dir_all(&self.data_dir)?;
        let tmp = self.data_dir.join("settings.json.tmp");
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            use std::io::Write;
            let mut f = opts.open(&tmp)?;
            f.write_all(&serde_json::to_vec_pretty(p)?)?;
        }
        std::fs::rename(&tmp, self.settings_path())?;
        Ok(())
    }

    pub fn settings(&self) -> Settings {
        self.settings.lock().unwrap().clone()
    }

    pub fn locked(&self) -> bool {
        self.lock
    }

    pub fn notify_only(&self) -> bool {
        self.notify_only
    }

    /// Einstellungen aus dem Web-Interface übernehmen und speichern.
    pub fn update_settings(&self, req: SettingsReq) -> Result<()> {
        if self.lock {
            bail!("Die Update-Einstellungen sind gesperrt (update-lock)");
        }
        let repo = req.repo.as_deref().map(normalize_repo).transpose()?;
        let token = req.token.as_deref().map(str::trim);
        if let Some(t) = token {
            validate_token(t)?;
        }
        let proxy = req.proxy.as_deref().map(normalize_proxy).transpose()?;
        let new_client = proxy.as_deref().map(build_client).transpose()?;

        let mut p = self.load_persisted();
        let mut s = self.settings.lock().unwrap();
        if let Some(r) = repo {
            p.repo = Some(r.clone());
            s.repo = r;
        }
        if let Some(t) = token {
            p.token = Some(t.to_string());
            s.token = Some(t.to_string()).filter(|t| !t.is_empty());
        }
        if let Some(v) = req.prereleases {
            p.prereleases = Some(v);
            s.prereleases = v;
        }
        if let Some(v) = req.auto {
            p.auto = Some(v);
            s.auto = v;
        }
        if let (Some(px), Some(c)) = (proxy, new_client) {
            p.proxy = Some(px.clone());
            s.proxy = px;
            *self.client.lock().unwrap() = c;
        }
        drop(s);
        self.save_persisted(&p)
            .context("Einstellungen konnten nicht gespeichert werden")?;

        let mut st = self.state.lock().unwrap();
        st.latest = None;
        st.last_error = None;
        st.checked_at = 0;
        Ok(())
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
        let client = match build_client(&s.proxy) {
            Ok(c) => {
                *self.client.lock().unwrap() = c.clone();
                c
            }
            Err(_) => self.client.lock().unwrap().clone(),
        };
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
        };
        Ok(Found {
            latest,
            asset,
            sums,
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

    async fn fetch_text(&self, s: &Settings, a: &GhAsset, max: usize) -> Result<String> {
        let resp = self
            .send(
                self.asset_request(s, a)?.timeout(Duration::from_secs(60)),
                s,
                "Prüfsummen konnten nicht geladen werden",
            )
            .await?;
        if !resp.status().is_success() {
            return Err(http_error(resp.status(), "Prüfsummen-Download"));
        }
        let b = read_limited(resp, max).await?;
        Ok(String::from_utf8_lossy(&b).into_owned())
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
        if self.notify_only {
            bail!("Installation ist abgeschaltet (update-notify-only)");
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
        let sums_text = self.fetch_text(&s, &sums, MAX_SUMS_BYTES).await?;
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
            let cmds = windows_update_commands(&setup, &dir.join("update.log"))?;
            for c in &cmds {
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
            let _ = run_cmd(&[
                "schtasks".into(),
                "/Delete".into(),
                "/TN".into(),
                WINDOWS_TASK.into(),
                "/F".into(),
            ])
            .await;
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

    /// Regelmäßig nach Updates suchen, bei `auto` auch installieren.
    pub async fn run_scheduler(self: std::sync::Arc<Self>) {
        if self.check_hours == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_secs(self.first_check_secs)).await;
        loop {
            match self.check(false).await {
                Ok(()) => {
                    let (auto, available) = {
                        let auto = self.settings().auto;
                        let st = self.state.lock().unwrap();
                        let av = st
                            .latest
                            .as_ref()
                            .is_some_and(|l| is_newer(&l.version, VERSION));
                        (auto, av)
                    };
                    if auto && available && !self.notify_only && self.can_apply() {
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
            tokio::time::sleep(Duration::from_secs(self.check_hours.saturating_mul(3600))).await;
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
            "lock": self.lock,
            "notify_only": self.notify_only,
            "check_hours": self.check_hours,
            "can_install": !self.notify_only && self.can_apply(),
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

    fn test_updater(name: &str) -> (Updater, PathBuf) {
        let dir = std::env::temp_dir().join(format!("wincache-upd-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("updates")).unwrap();
        let cfg =
            <Config as clap::Parser>::parse_from(["wincache", "--data-dir", dir.to_str().unwrap()]);
        (Updater::new(&cfg).unwrap(), dir)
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
    fn settings_are_persisted_and_validated() {
        let (u, dir) = test_updater("settings");
        assert_eq!(u.settings().repo, crate::config::DEFAULT_UPDATE_REPO);
        u.update_settings(SettingsReq {
            repo: Some("Foo/Bar".into()),
            token: Some(" abc123 ".into()),
            prereleases: Some(true),
            auto: None,
            proxy: Some(" proxy.example:3128 ".into()),
        })
        .unwrap();
        assert_eq!(u.settings().proxy, "http://proxy.example:3128");
        let s = u.settings();
        assert_eq!(
            (s.repo.as_str(), s.token.as_deref(), s.prereleases, s.auto),
            ("Foo/Bar", Some("abc123"), true, false)
        );

        // ungültige Eingabe ändert nichts
        assert!(u
            .update_settings(SettingsReq {
                repo: Some("../etc".into()),
                ..Default::default()
            })
            .is_err());
        assert_eq!(u.settings().repo, "Foo/Bar");

        // neue Instanz liest die gespeicherten Werte; leerer Token entfernt ihn
        let cfg =
            <Config as clap::Parser>::parse_from(["wincache", "--data-dir", dir.to_str().unwrap()]);
        let u2 = Updater::new(&cfg).unwrap();
        assert_eq!(u2.settings().repo, "Foo/Bar");
        assert_eq!(u2.settings().token.as_deref(), Some("abc123"));
        u2.update_settings(SettingsReq {
            token: Some(String::new()),
            ..Default::default()
        })
        .unwrap();
        assert!(u2.settings().token.is_none());
        assert!(!u2.view().to_string().contains("abc123"));

        // gesperrt
        let cfg = <Config as clap::Parser>::parse_from([
            "wincache",
            "--data-dir",
            dir.to_str().unwrap(),
            "--update-lock",
        ]);
        let locked = Updater::new(&cfg).unwrap();
        assert!(locked
            .update_settings(SettingsReq {
                repo: Some("A/b".into()),
                ..Default::default()
            })
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_commands() {
        let cmds = windows_update_commands(
            Path::new(r"C:\ProgramData\WinCache\updates\setup.exe"),
            Path::new(r"C:\ProgramData\WinCache\updates\update.log"),
        )
        .unwrap();
        assert_eq!(cmds.len(), 2);
        let create = &cmds[0];
        assert_eq!(&create[..2], ["schtasks", "/Create"]);
        let tr = &create[create.iter().position(|a| a == "/TR").unwrap() + 1];
        assert!(tr.starts_with(r"C:\ProgramData\WinCache\updates\setup.exe /VERYSILENT"));
        assert!(tr.contains("/SUPPRESSMSGBOXES") && tr.contains("/NORESTART"));
        assert!(create.iter().any(|a| a == "SYSTEM"));
        assert_eq!(cmds[1], ["schtasks", "/Run", "/TN", "WinCacheUpdate"]);

        let spaced = windows_update_commands(
            Path::new(r"D:\Mein Cache\u\setup.exe"),
            Path::new(r"D:\Mein Cache\u\update.log"),
        )
        .unwrap();
        assert!(spaced[0].iter().any(|a| a.starts_with("\"D:\\Mein Cache")));

        let long = format!("C:\\{}\\setup.exe", "x".repeat(300));
        assert!(windows_update_commands(Path::new(&long), Path::new("l.log")).is_err());
    }
}

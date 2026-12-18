use anyhow::{bail, Context, Result};
use clap::{CommandFactory, Parser};
use std::{
    ffi::OsString,
    net::SocketAddr,
    path::{Path, PathBuf},
};

/// Version dieses Builds (in CI aus `WINCACHE_VERSION`, sonst aus Cargo.toml).
pub const VERSION: &str = env!("WINCACHE_BUILD_VERSION");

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

/// Standard-Repository für Updates.
pub const DEFAULT_UPDATE_REPO: &str = "Wolken-Group/WinCache";

pub fn default_data_dir() -> PathBuf {
    if cfg!(windows) {
        let base =
            std::env::var_os("ProgramData").unwrap_or_else(|| OsString::from(r"C:\ProgramData"));
        PathBuf::from(base).join("WinCache")
    } else if Path::new("/var/lib/wincache").is_dir() {
        PathBuf::from("/var/lib/wincache")
    } else {
        PathBuf::from("data")
    }
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "wincache",
    version = VERSION,
    about = "WinCache – einfacher Caching-Server für Microsoft-Inhalte (ohne Azure) mit Web-Interface",
    after_help = "Einstellungen lassen sich auch in einer TOML-Datei ablegen (--config). \
Rangfolge: Kommandozeile > Konfigurationsdatei > Umgebungsvariable > Standardwert."
)]
pub struct Config {
    /// Konfigurationsdatei (TOML, Schlüssel wie die Optionen ohne "--").
    /// Standard: %ProgramData%\WinCache\wincache.toml bzw. /etc/wincache/wincache.toml bzw. ./wincache.toml
    #[arg(long, env = "WINCACHE_CONFIG", value_name = "DATEI")]
    pub config: Option<PathBuf>,

    /// Adresse des Cache-Servers (Clients verbinden sich hierher, Port 80)
    #[arg(long, env = "WINCACHE_LISTEN", default_value = "0.0.0.0:80")]
    pub listen: SocketAddr,

    /// Adresse des Web-Interfaces
    #[arg(long, env = "WINCACHE_ADMIN_LISTEN", default_value = "0.0.0.0:8080")]
    pub admin_listen: SocketAddr,

    /// Web-Interface komplett abschalten
    #[arg(long, env = "WINCACHE_NO_ADMIN")]
    pub no_admin: bool,

    /// Token für Änderungen im Web-Interface (Cache leeren, Update installieren, …).
    /// Ohne Angabe wird beim ersten Start ein Token erzeugt und in <data-dir>/admin-token abgelegt.
    #[arg(long, env = "WINCACHE_ADMIN_TOKEN", hide_env_values = true)]
    pub admin_token: Option<String>,

    /// Datenverzeichnis (Einstellungen, Admin-Token, Updates, Standard-Cache)
    #[arg(long, env = "WINCACHE_DATA_DIR", default_value_os_t = default_data_dir())]
    pub data_dir: PathBuf,

    /// Verzeichnis für den Cache (Standard: <data-dir>/cache)
    #[arg(long, env = "WINCACHE_CACHE_DIR")]
    pub cache_dir: Option<PathBuf>,

    /// Logdatei (mit einfacher Rotation). Ohne Angabe wird nach stderr geloggt.
    #[arg(long, env = "WINCACHE_LOG_FILE")]
    pub log_file: Option<PathBuf>,

    /// Maximale Cachegröße in MiB (Standard: 100 GiB)
    #[arg(long, env = "WINCACHE_MAX_SIZE_MB", default_value_t = 102_400)]
    pub max_size_mb: u64,

    /// Slice-Größe in KiB (Teilstücke, die einzeln geladen und gespeichert werden).
    /// Standard 1024 = die Piece-Größe der Delivery Optimization: Jede Client-Anfrage entspricht genau einem Slice.
    #[arg(long, default_value_t = 1024)]
    pub slice_kb: u64,

    /// Objekte älter als so viele Tage werden neu geladen
    #[arg(long, default_value_t = 30)]
    pub max_age_days: u64,

    /// Zusätzlich erlaubte Host-Suffixe (mehrfach angebbar, z. B. --allow-host example.com)
    #[arg(long = "allow-host", value_name = "SUFFIX")]
    pub allow_host: Vec<String>,

    /// Zusätzliche Hosts, die nur durchgereicht werden (mehrfach angebbar)
    #[arg(long = "bypass-host", value_name = "HOST")]
    pub bypass_host: Vec<String>,

    /// Protokoll zum Ursprungsserver
    #[arg(long, default_value = "http", value_parser = ["http", "https"])]
    pub upstream_scheme: String,

    /// Alle Upstream-Anfragen an diese Basis-URL senden (Tests, Kaskadierung)
    #[arg(long, value_name = "URL")]
    pub upstream_base: Option<String>,

    /// Intervall der Aufräum-/Verdrängungsläufe in Sekunden
    #[arg(long, default_value_t = 600)]
    pub sweep_secs: u64,

    /// Objekte, auf die zuletzt innerhalb dieser Zeit zugegriffen wurde, werden nicht verdrängt
    #[arg(long, default_value_t = 120)]
    pub evict_grace_secs: u64,

    /// GitHub-Repository für Updates (Owner/Name); im Web-Interface änderbar
    #[arg(long, env = "WINCACHE_UPDATE_REPO", default_value = DEFAULT_UPDATE_REPO)]
    pub update_repo: String,

    /// Optionaler GitHub-Token (für private Repositories / höheres API-Limit); im Web-Interface änderbar
    #[arg(long, env = "WINCACHE_UPDATE_TOKEN", hide_env_values = true)]
    pub update_token: Option<String>,

    /// Proxy für die Update-Funktion (http://Server:Port, ggf. mit Zugangsdaten) oder "direct" für keinen Proxy;
    /// leer = Einstellungen des Systems (HTTPS_PROXY u. a.). Im Web-Interface änderbar.
    #[arg(long, env = "WINCACHE_UPDATE_PROXY", hide_env_values = true)]
    pub update_proxy: Option<String>,

    /// Basis-URL der GitHub-API (GitHub Enterprise oder Tests)
    #[arg(
        long,
        env = "WINCACHE_UPDATE_API",
        default_value = "https://api.github.com"
    )]
    pub update_api: String,

    /// Auch Vorabversionen (Branch-Builds) als Update anbieten
    #[arg(long, env = "WINCACHE_UPDATE_PRERELEASES")]
    pub update_prereleases: bool,

    /// Gefundene Updates automatisch installieren
    #[arg(long, env = "WINCACHE_UPDATE_AUTO")]
    pub update_auto: bool,

    /// Alle N Stunden nach Updates suchen (0 = nie automatisch)
    #[arg(long, default_value_t = 6)]
    pub update_check_hours: u64,

    /// Wartezeit bis zur ersten automatischen Update-Prüfung nach dem Start (Sekunden)
    #[arg(long, default_value_t = 30, hide = true)]
    pub update_first_check_secs: u64,

    /// Repository, Token und Optionen der Update-Funktion im Web-Interface sperren
    #[arg(long, env = "WINCACHE_UPDATE_LOCK")]
    pub update_lock: bool,

    /// Updates nur anzeigen, nie installieren (weder per Klick noch automatisch)
    #[arg(long, env = "WINCACHE_UPDATE_NOTIFY_ONLY")]
    pub update_notify_only: bool,
}

pub fn host_matches(host: &str, suffix: &str) -> bool {
    let s = suffix
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_ascii_lowercase();
    !s.is_empty() && (host == s || host.ends_with(&format!(".{s}")))
}

impl Config {
    /// Kommandozeile, Konfigurationsdatei und Umgebung zusammenführen. Beendet das Programm
    /// bei Fehlern in der Kommandozeile wie üblich mit einer Meldung.
    pub fn load() -> Result<(Self, Option<PathBuf>)> {
        let argv: Vec<OsString> = std::env::args_os().collect();
        let file = find_config_file(&argv)?;
        let merged = match &file {
            Some(path) => merge_config_file(argv, path)?,
            None => argv,
        };
        Ok((Self::parse_from(merged), file))
    }

    pub fn cache_path(&self) -> PathBuf {
        self.cache_dir
            .clone()
            .unwrap_or_else(|| self.data_dir.join("cache"))
    }

    pub fn slice_bytes(&self) -> u64 {
        self.slice_kb.max(64) * 1024
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_size_mb * 1024 * 1024
    }

    pub fn allowed_hosts(&self) -> Vec<String> {
        DEFAULT_ALLOWED
            .iter()
            .map(|s| s.to_string())
            .chain(self.allow_host.iter().cloned())
            .collect()
    }

    pub fn bypass_hosts(&self) -> Vec<String> {
        DEFAULT_BYPASS
            .iter()
            .map(|s| s.to_string())
            .chain(self.bypass_host.iter().cloned())
            .collect()
    }

    pub fn is_allowed(&self, host: &str) -> bool {
        self.allowed_hosts().iter().any(|s| host_matches(host, s))
    }

    pub fn is_bypass(&self, host: &str) -> bool {
        self.bypass_hosts().iter().any(|s| host_matches(host, s))
    }
}

// ---------------------------------------------------------------------------
// Konfigurationsdatei
// ---------------------------------------------------------------------------

/// Pfad der Konfigurationsdatei: --config, WINCACHE_CONFIG, sonst die erste vorhandene
/// Standarddatei. `Ok(None)` heißt: keine Datei verwenden.
fn find_config_file(argv: &[OsString]) -> Result<Option<PathBuf>> {
    let mut explicit: Option<PathBuf> = None;
    let mut i = 1;
    while i < argv.len() {
        let a = argv[i].to_string_lossy();
        if a == "--config" {
            explicit = argv.get(i + 1).map(PathBuf::from);
            i += 1;
        } else if let Some(v) = a.strip_prefix("--config=") {
            explicit = Some(PathBuf::from(v));
        }
        i += 1;
    }
    if explicit.is_none() {
        explicit = std::env::var_os("WINCACHE_CONFIG")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
    }
    if let Some(p) = explicit {
        if !p.is_file() {
            bail!("Konfigurationsdatei {} nicht gefunden", p.display());
        }
        return Ok(Some(p));
    }
    let mut candidates = Vec::new();
    if cfg!(windows) {
        if let Some(pd) = std::env::var_os("ProgramData") {
            candidates.push(PathBuf::from(pd).join("WinCache").join("wincache.toml"));
        }
    } else {
        candidates.push(PathBuf::from("/etc/wincache/wincache.toml"));
    }
    candidates.push(PathBuf::from("wincache.toml"));
    Ok(candidates.into_iter().find(|p| p.is_file()))
}

fn merge_config_file(argv: Vec<OsString>, path: &Path) -> Result<Vec<OsString>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("{} konnte nicht gelesen werden", path.display()))?;
    let known: Vec<String> = Config::command()
        .get_arguments()
        .filter_map(|a| a.get_long().map(str::to_owned))
        .collect();
    merge_toml(argv, &text, &known)
        .with_context(|| format!("Fehler in der Konfigurationsdatei {}", path.display()))
}

/// Werte aus der TOML-Datei als `--schlüssel=wert` vor die übrigen Argumente stellen –
/// außer für Schlüssel, die schon auf der Kommandozeile stehen (die gewinnt).
fn merge_toml(argv: Vec<OsString>, text: &str, known: &[String]) -> Result<Vec<OsString>> {
    let table: toml::Table = text.parse().context("ungültiges TOML")?;
    let on_cli = |key: &str| {
        argv.iter().skip(1).any(|a| {
            let a = a.to_string_lossy();
            a == format!("--{key}") || a.starts_with(&format!("--{key}="))
        })
    };

    let mut injected: Vec<OsString> = Vec::new();
    for (raw, value) in &table {
        let key = raw.replace('_', "-");
        if key == "config" || key == "help" || key == "version" || !known.contains(&key) {
            bail!("Unbekannter Schlüssel '{raw}'");
        }
        if on_cli(&key) {
            continue;
        }
        let mut one = |v: &toml::Value| -> Result<()> {
            match v {
                toml::Value::String(s) => injected.push(format!("--{key}={s}").into()),
                toml::Value::Integer(n) => injected.push(format!("--{key}={n}").into()),
                toml::Value::Boolean(true) => injected.push(format!("--{key}").into()),
                toml::Value::Boolean(false) => {}
                _ => bail!("Schlüssel '{raw}': nur Text, Zahl, Ja/Nein oder Liste davon erlaubt"),
            }
            Ok(())
        };
        match value {
            toml::Value::Array(items) => {
                for it in items {
                    one(it)?;
                }
            }
            v => one(v)?,
        }
    }

    let mut out = Vec::with_capacity(argv.len() + injected.len());
    let mut it = argv.into_iter();
    out.extend(it.next()); // Programmname
    out.extend(injected);
    out.extend(it);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn known() -> Vec<String> {
        Config::command()
            .get_arguments()
            .filter_map(|a| a.get_long().map(str::to_owned))
            .collect()
    }

    fn args(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn suffix_matching() {
        assert!(host_matches(
            "dl.delivery.mp.microsoft.com",
            "delivery.mp.microsoft.com"
        ));
        assert!(host_matches("windowsupdate.com", ".windowsupdate.com"));
        assert!(host_matches("a.b.windowsupdate.com", "*.windowsupdate.com"));
        assert!(!host_matches("evilwindowsupdate.com", "windowsupdate.com"));
        assert!(!host_matches(
            "windowsupdate.com.evil.org",
            "windowsupdate.com"
        ));
        assert!(!host_matches("x.com", ""));
    }

    #[test]
    fn toml_values_become_args() {
        let toml = r#"
            listen = "127.0.0.1:81"
            max_size_mb = 500
            update-auto = true
            no-admin = false
            allow-host = ["a.example", "b.example"]
        "#;
        let out = merge_toml(args(&["wincache"]), toml, &known()).unwrap();
        let out: Vec<String> = out
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        assert_eq!(out[0], "wincache");
        assert!(out.contains(&"--listen=127.0.0.1:81".to_string()));
        assert!(out.contains(&"--max-size-mb=500".to_string()));
        assert!(out.contains(&"--update-auto".to_string()));
        assert!(out.contains(&"--allow-host=a.example".to_string()));
        assert!(out.contains(&"--allow-host=b.example".to_string()));
        assert!(!out.iter().any(|a| a.contains("no-admin")));
    }

    #[test]
    fn command_line_beats_file() {
        let out = merge_toml(
            args(&["wincache", "--listen", "0.0.0.0:99", "--slice-kb=512"]),
            "listen = \"1.2.3.4:5\"\nslice-kb = 1024\nmax-age-days = 7",
            &known(),
        )
        .unwrap();
        let cfg = Config::parse_from(out);
        assert_eq!(cfg.listen.to_string(), "0.0.0.0:99");
        assert_eq!(cfg.slice_kb, 512);
        assert_eq!(cfg.max_age_days, 7);
    }

    #[test]
    fn unknown_or_bad_keys_fail() {
        assert!(merge_toml(args(&["wincache"]), "foo = 1", &known()).is_err());
        assert!(merge_toml(args(&["wincache"]), "config = \"x\"", &known()).is_err());
        assert!(merge_toml(args(&["wincache"]), "listen = {a = 1}", &known()).is_err());
        assert!(merge_toml(args(&["wincache"]), "listen = ", &known()).is_err());
    }

    #[test]
    fn windows_style_paths_in_literal_strings() {
        let out = merge_toml(
            args(&["wincache"]),
            r"data-dir = 'C:\ProgramData\WinCache'",
            &known(),
        )
        .unwrap();
        let cfg = Config::parse_from(out);
        assert_eq!(cfg.data_dir, PathBuf::from(r"C:\ProgramData\WinCache"));
    }
}

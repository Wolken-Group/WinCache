//! Start-Parameter. Alle Einstellungen des Betriebs (Ports, Cache, Update, Anmeldung, HTTPS, Aufbewahrung …) liegen in
//! PostgreSQL und werden ausschließlich im Web-Interface geändert. Auf der Kommandozeile stehen nur das Datenverzeichnis,
//! die Datenbank-Einrichtung und Notausgänge für den Fall, dass man sich ausgesperrt hat.

use clap::{Args, Parser, Subcommand};
use std::{
    ffi::OsString,
    net::SocketAddr,
    path::{Path, PathBuf},
};

/// Version dieses Builds (in CI aus `WINCACHE_VERSION`, sonst aus Cargo.toml).
pub const VERSION: &str = env!("WINCACHE_BUILD_VERSION");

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
    after_help = "Alle Einstellungen stehen in PostgreSQL und werden im Web-Interface geändert. \
Die Datenbank wird mit „wincache db-setup“ eingerichtet."
)]
pub struct Cli {
    /// Datenverzeichnis (Schlüsseldatei, Datenbank-Zugangsdaten, Update-Dateien, Standard-Cache)
    #[arg(long, env = "WINCACHE_DATA_DIR", default_value_os_t = default_data_dir(), global = true)]
    pub data_dir: PathBuf,

    /// Datenbank-Verbindung als URL (postgresql://Benutzer:Kennwort@Server/Datenbank?sslmode=require); überschreibt die
    /// mit „db-setup“ gespeicherten Zugangsdaten (Container, Tests)
    #[arg(long, env = "WINCACHE_DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,

    /// Notausgang: Adresse des Web-Interfaces nur für diesen Lauf (statt der gespeicherten Einstellung)
    #[arg(long, env = "WINCACHE_ADMIN_LISTEN", value_name = "ADRESSE:PORT")]
    pub admin_listen: Option<SocketAddr>,

    /// Notausgang: HTTPS in diesem Lauf abschalten (Web-Interface und HTTPS-Port des Caches), falls das Zertifikat unbrauchbar ist
    #[arg(long)]
    pub no_https: bool,

    /// Notausgang: diese Konten oder Gruppen (DOMÄNE\name) sind in diesem Lauf zusätzlich Administratoren
    #[arg(long = "admins", value_name = "KONTO")]
    pub admins: Vec<String>,

    /// Notausgang: Anmeldeeinstellungen löschen und beenden. Danach gilt wieder der Einrichtungsmodus (Zugriff nur
    /// vom Server selbst, bis die Anmeldung neu eingerichtet ist)
    #[arg(long)]
    pub reset_login: bool,

    /// Überwacher: startet WinCache nach einem im Web-Interface angeforderten Neustart selbst neu und nach einem
    /// Absturz mit Wartezeit wieder (für die Windows-Aufgabenplanung, die den Neustart nicht zuverlässig übernimmt)
    #[arg(long, hide = true)]
    pub supervise: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum Command {
    /// Zugangsdaten der PostgreSQL-Datenbank speichern, Verbindung prüfen und das Schema anlegen
    DbSetup(DbSetup),
}

#[derive(Args, Debug, Clone)]
pub struct DbSetup {
    /// Server (Name oder Adresse) oder Verzeichnis des Unix-Sockets (z. B. /var/run/postgresql)
    #[arg(long, default_value = "localhost")]
    pub host: String,
    #[arg(long, default_value_t = 5432)]
    pub port: u16,
    #[arg(long, default_value = "wincache")]
    pub database: String,
    #[arg(long, default_value = "wincache")]
    pub user: String,
    /// Kennwort (besser über die Umgebungsvariable, damit es nicht in der Prozessliste steht)
    #[arg(
        long,
        env = "WINCACHE_DB_PASSWORD",
        hide_env_values = true,
        default_value = ""
    )]
    pub password: String,
    /// Datei, aus der das Kennwort gelesen wird (erste Zeile; für den Installer)
    #[arg(long, value_name = "DATEI")]
    pub password_file: Option<PathBuf>,
    /// disable, allow, prefer, require, verify-ca oder verify-full
    #[arg(long, default_value = "prefer")]
    pub sslmode: String,
}

/// Laufzeit-Parameter, die aus Kommandozeile und Umgebung stammen (nicht aus der Datenbank).
#[derive(Clone, Debug)]
pub struct Boot {
    pub data_dir: PathBuf,
    pub admin_listen: Option<SocketAddr>,
    pub no_https: bool,
    pub admins: Vec<String>,
    /// Nur für Tests: alle Upstream-Anfragen an diese Basis-URL senden
    pub upstream_base: Option<String>,
}

impl Boot {
    pub fn from_cli(c: &Cli) -> Self {
        Self {
            data_dir: c.data_dir.clone(),
            admin_listen: c.admin_listen,
            no_https: c.no_https,
            admins: c.admins.clone(),
            upstream_base: std::env::var("WINCACHE_UPSTREAM_BASE")
                .ok()
                .filter(|v| !v.is_empty()),
        }
    }
}

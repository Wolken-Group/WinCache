mod admin;
mod applog;
mod auth;
mod certdiag;
mod config;
mod crypto;
mod db;
mod evict;
mod metrics;
mod proxy;
mod server;
mod settings;
mod setup;
mod statsq;
mod store;
mod tls;
mod update;
mod util;
mod winstore;

use anyhow::{bail, Context, Result};
use clap::Parser;
use config::{Boot, Cli, Command, VERSION};
use proxy::App;
use std::{process::ExitCode, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

/// Beendigungscode bei einem im Web-Interface angeforderten Neustart: systemd (Restart=always) bzw. unter Windows
/// der Überwacher (`--supervise`, von der Aufgabenplanung gestartet) starten das Programm danach erneut.
const EXIT_RESTART: u8 = 75;

/// Überwacher (`--supervise`): startet das Programm als Unterprozess und nach einem angeforderten Neustart (Code 75)
/// sofort erneut, nach einem Absturz mit wachsender Wartezeit (10 s bis 5 min). Ein normales Ende (Code 0) beendet auch
/// den Überwacher. Unter Windows nötig, weil die Aufgabenplanung nach einem Beenden mit Code 75 nicht zuverlässig neu startet.
fn supervise() -> ExitCode {
    use std::process::Command as Proc;
    let exe = match std::env::current_exe() {
        Ok(e) => e,
        Err(e) => {
            eprintln!("Fehler: Programmpfad unbekannt: {e}");
            return ExitCode::FAILURE;
        }
    };
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .filter(|a| a != "--supervise")
        .collect();
    let base = Duration::from_secs(10);
    let mut wait = base;
    loop {
        let started = std::time::Instant::now();
        match Proc::new(&exe).args(&args).status() {
            Ok(s) if s.success() => return ExitCode::SUCCESS,
            Ok(s) if s.code() == Some(i32::from(EXIT_RESTART)) => {
                wait = base;
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
            Ok(s) => eprintln!(
                "WinCache wurde unerwartet beendet ({s}); neuer Start in {} s",
                wait.as_secs()
            ),
            Err(e) => eprintln!(
                "Fehler: WinCache konnte nicht gestartet werden: {e}; neuer Versuch in {} s",
                wait.as_secs()
            ),
        }
        std::thread::sleep(wait);
        // Lief der Prozess länger als eine Minute, war es kein Startfehler: wieder mit kurzer Wartezeit beginnen
        wait = if started.elapsed() > Duration::from_secs(60) {
            base
        } else {
            (wait * 2).min(Duration::from_secs(300))
        };
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    if cli.supervise && cli.command.is_none() {
        return supervise();
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(512)
        .thread_name("wincache")
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("Fehler: Laufzeit konnte nicht gestartet werden: {e}");
            return ExitCode::FAILURE;
        }
    };
    let data_dir = cli.data_dir.clone();
    match rt.block_on(run(cli)) {
        Ok(code) => {
            // Hängende Hintergrundaufgaben (z. B. blockierende Dateizugriffe) nicht abwarten
            rt.shutdown_timeout(Duration::from_secs(3));
            code
        }
        Err(e) => {
            eprintln!("Fehler: {e:#}");
            // Unter Windows läuft WinCache ohne Konsole (Aufgabenplanung): Startfehler zusätzlich in eine Datei schreiben.
            if std::fs::create_dir_all(&data_dir).is_ok() {
                use std::io::Write;
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(data_dir.join("startup-error.log"))
                {
                    let _ = writeln!(
                        f,
                        "{} Fehler beim Start (Version {VERSION}): {e:#}",
                        util::now_secs()
                    );
                }
            }
            ExitCode::FAILURE
        }
    }
}

/// Mehr gleichzeitig offene Verbindungen erlauben (Standard unter Linux oft nur 1024 Dateien).
#[cfg(unix)]
fn raise_file_limit() {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return;
        }
        let want = lim.rlim_max.min(65_536);
        if lim.rlim_cur < want {
            lim.rlim_cur = want;
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
        }
    }
}

#[cfg(not(unix))]
fn raise_file_limit() {}

/// Datenbank erreichbar machen: mehrfach versuchen, weil PostgreSQL beim Systemstart oft später bereit ist.
async fn connect_with_retry(
    target: &db::DbTarget,
    max_wait: Duration,
) -> Result<tokio_postgres::Client> {
    let start = std::time::Instant::now();
    let mut warned = false;
    loop {
        match db::connect_once(target).await {
            Ok(c) => return Ok(c),
            Err(e) => {
                if start.elapsed() >= max_wait {
                    return Err(e.context(format!("Datenbank {}", target.describe())));
                }
                if !warned {
                    tracing::warn!("Datenbank noch nicht erreichbar, versuche es weiter: {e:#}");
                    warned = true;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
}

/// Erste Zeile einer Kennwortdatei (ohne Byte-Order-Mark und Zeilenende).
fn first_line(raw: &str) -> String {
    raw.trim_start_matches('\u{feff}')
        .lines()
        .next()
        .unwrap_or("")
        .to_string()
}

async fn db_setup(cli: &Cli, a: &config::DbSetup, vault: &crypto::Vault) -> Result<ExitCode> {
    let mut a = a.clone();
    if let Some(f) = &a.password_file {
        let raw = std::fs::read_to_string(f)
            .map_err(|e| anyhow::anyhow!("Kennwortdatei {} nicht lesbar: {e}", f.display()))?;
        a.password = first_line(&raw);
    }
    let a = &a;
    // Erst die Verbindung prüfen (mit den neuen Angaben, ohne etwas zu speichern), dann speichern.
    let tmp = std::env::temp_dir().join(format!("wincache-dbsetup-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;
    let res = async {
        db::save_db_file(
            &tmp,
            vault,
            &a.host,
            a.port,
            &a.database,
            &a.user,
            &a.password,
            &a.sslmode,
        )?;
        let target = db::load_target(&tmp, vault, None)?;
        let mut c = db::connect_once(&target).await?;
        let (num, ver) = db::server_version(&c).await?;
        if num < 140000 {
            bail!("PostgreSQL 14 oder neuer wird benötigt (gefunden: {ver})");
        }
        db::migrate(&mut c).await?;
        Ok::<_, anyhow::Error>((target.describe(), ver))
    }
    .await;
    let _ = std::fs::remove_dir_all(&tmp);
    let (desc, ver) = res?;
    db::save_db_file(
        &cli.data_dir,
        vault,
        &a.host,
        a.port,
        &a.database,
        &a.user,
        &a.password,
        &a.sslmode,
    )?;
    println!("Datenbank eingerichtet: {desc}");
    println!("{ver}");
    println!(
        "Zugangsdaten gespeichert in {}",
        db::db_file_path(&cli.data_dir).display()
    );
    Ok(ExitCode::SUCCESS)
}

async fn run(cli: Cli) -> Result<ExitCode> {
    std::fs::create_dir_all(&cli.data_dir).with_context(|| {
        format!(
            "Datenverzeichnis {} nicht beschreibbar",
            cli.data_dir.display()
        )
    })?;
    let log_rx = setup::init_logging(&cli.data_dir)?;
    db::install_crypto_provider();
    raise_file_limit();
    let vault = Arc::new(crypto::Vault::open(&cli.data_dir)?);

    if let Some(Command::DbSetup(a)) = &cli.command {
        return db_setup(&cli, a, &vault).await;
    }

    tracing::info!("WinCache {VERSION} startet");
    let boot = Boot::from_cli(&cli);
    let target = db::load_target(&cli.data_dir, &vault, cli.database_url.as_deref())?;
    tracing::info!("Datenbank: {}", target.describe());
    let mut c = connect_with_retry(&target, Duration::from_secs(120)).await?;
    let (ver_num, ver_text) = db::server_version(&c).await?;
    if ver_num < 140000 {
        bail!("PostgreSQL 14 oder neuer wird benötigt (gefunden: {ver_text})");
    }
    db::migrate(&mut c).await?;
    drop(c);
    let pool = db::make_pool(&target, 16)?;

    if cli.reset_login {
        let n = settings::Hub::reset_login(&pool).await?;
        println!("{n} Anmeldeeinstellung(en) gelöscht. Nach dem Start gilt der Einrichtungsmodus: das Web-Interface ist nur auf dem Server selbst (http://localhost:<Port>) erreichbar, bis die Anmeldung neu eingerichtet ist.");
        return Ok(ExitCode::SUCCESS);
    }

    let hub = settings::Hub::load(pool.clone(), vault.clone()).await?;
    let (metrics, events) = metrics::Metrics::new();
    let shutdown = CancellationToken::new();
    let app = App::new(
        boot,
        hub.clone(),
        pool.clone(),
        metrics.clone(),
        shutdown.clone(),
        target.describe(),
        ver_text,
    )?;
    if !app.boot.admins.is_empty() {
        tracing::warn!(
            "Notfall-Option --admins aktiv: {} gelten in diesem Lauf als Administratoren",
            app.boot.admins.join(", ")
        );
    }
    if app.boot.no_https {
        tracing::warn!("Notfall-Option --no-https aktiv: kein HTTPS in diesem Lauf");
    }
    if let Err(e) = app.tls.load(&hub, &pool).await {
        tracing::warn!("Gespeichertes Zertifikat nicht verwendbar: {e:#}");
    }
    // Zertifikat aus Datei oder Zertifikatsspeicher: Erneuerungen ohne Neustart übernehmen
    {
        let (app, hub, stop) = (app.clone(), hub.clone(), shutdown.clone());
        // Prüfabstand: 30 Sekunden (nur für Tests über die Umgebung änderbar)
        let every = std::env::var("WINCACHE_TLS_REFRESH_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|v| (1..=3600).contains(v))
            .unwrap_or(30);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = tokio::time::sleep(std::time::Duration::from_secs(every)) => {}
                }
                let s = hub.get().s.clone();
                if app.tls.refresh(&s).await {
                    hub.poke();
                }
            }
        });
    }
    {
        let snap = hub.get();
        tracing::info!(
            "Cache: {} (max. {} MiB), Slices: {} KiB, Anmeldung: {}",
            app.cache_dir.display(),
            snap.s.max_size_mb,
            snap.s.slice_bytes() / 1024,
            if snap.s.login_configured() {
                "Active Directory"
            } else {
                "noch nicht eingerichtet (Einrichtungsmodus, nur lokaler Zugriff)"
            }
        );
    }

    let log_task = tokio::spawn(applog::run_log_writer(log_rx, pool.clone()));
    let agg_task = tokio::spawn(metrics::run_aggregator(
        metrics.clone(),
        events,
        hub.clone(),
        pool.clone(),
        shutdown.clone(),
    ));
    tokio::spawn(metrics::run_maintenance(hub.clone(), pool.clone()));
    tokio::spawn(evict::run_sweeper(app.clone()));
    app.updater.on_start().await;
    tokio::spawn(app.updater.clone().run_scheduler());
    tokio::spawn(server::supervise(app.clone()));

    tokio::select! {
        _ = shutdown_signal() => tracing::info!("Beende …"),
        _ = shutdown.cancelled() => tracing::info!("Beende (Neustart angefordert: {}) …", app.restart_requested.load(std::sync::atomic::Ordering::Relaxed)),
    }
    shutdown.cancel();
    let restart = app
        .restart_requested
        .load(std::sync::atomic::Ordering::Relaxed);
    // Statistik der letzten Sekunden noch in die Datenbank schreiben
    let _ = tokio::time::timeout(Duration::from_secs(10), agg_task).await;
    drop(app);
    let _ = tokio::time::timeout(Duration::from_secs(3), log_task).await;
    Ok(if restart {
        ExitCode::from(EXIT_RESTART)
    } else {
        ExitCode::SUCCESS
    })
}

/// Strg+C bzw. unter Unix auch SIGTERM (systemd stop).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::first_line;

    #[test]
    fn kennwortdatei_erste_zeile() {
        assert_eq!(first_line("geheim"), "geheim");
        assert_eq!(first_line("geheim\r\nzweite"), "geheim");
        assert_eq!(first_line("\u{feff}ge heim \n"), "ge heim ");
        assert_eq!(first_line(""), "");
    }
}

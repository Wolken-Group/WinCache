mod admin;
mod certdiag;
mod config;
mod evict;
mod proxy;
mod setup;
mod stats;
mod store;
mod update;

use anyhow::Context;
use config::{Config, VERSION};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use proxy::App;
use std::{sync::Arc, time::Duration};
use tokio::net::TcpListener;

async fn accept_loop(app: Arc<App>, listener: TcpListener) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let _ = stream.set_nodelay(true);
                let app = app.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| proxy::handle(app.clone(), peer, req));
                    if let Err(e) = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await
                    {
                        tracing::debug!("{peer}: Verbindung beendet: {e}");
                    }
                });
            }
            Err(e) => {
                tracing::warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("Fehler: {e:#}");
        // Unter Windows läuft WinCache ohne Konsole (Aufgabenplanung): Startfehler zusätzlich in eine Datei schreiben.
        let dir = config::default_data_dir();
        if std::fs::create_dir_all(&dir).is_ok() {
            use std::io::Write;
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("startup-error.log"))
            {
                let _ = writeln!(
                    f,
                    "{} Fehler beim Start (Version {VERSION}): {e:#}",
                    stats::now_secs()
                );
            }
        }
        std::process::exit(1);
    }
}

async fn run() -> anyhow::Result<()> {
    let (mut cfg, config_file) = Config::load().context("Konfiguration fehlerhaft")?;
    std::fs::create_dir_all(&cfg.data_dir).with_context(|| {
        format!(
            "Datenverzeichnis {} nicht beschreibbar",
            cfg.data_dir.display()
        )
    })?;
    setup::init_logging(cfg.log_file.as_deref())?;

    tracing::info!("WinCache {VERSION} startet");
    match &config_file {
        Some(p) => tracing::info!("Konfiguration: {}", p.display()),
        None => {
            tracing::info!("Keine Konfigurationsdatei – es gelten Standardwerte und Kommandozeile")
        }
    }

    // Admin-Token: ausdrücklich gesetzt, sonst aus <data-dir>/admin-token (wird beim ersten Start erzeugt).
    if !cfg.no_admin && !cfg.admin_token.as_deref().is_some_and(|t| !t.is_empty()) {
        let path = cfg.data_dir.join("admin-token");
        match setup::load_or_create_token(&path) {
            Ok(t) => {
                tracing::info!(
                    "Admin-Token für das Web-Interface steht in {}",
                    path.display()
                );
                cfg.admin_token = Some(t);
            }
            Err(e) => {
                tracing::warn!(
                    "Admin-Token nicht verfügbar ({e:#}) – Web-Interface ist schreibgeschützt"
                );
                cfg.admin_token = None;
            }
        }
    }

    let cache_dir = cfg.cache_path();
    std::fs::create_dir_all(cache_dir.join("objects")).with_context(|| {
        format!(
            "Cache-Verzeichnis {} nicht beschreibbar",
            cache_dir.display()
        )
    })?;
    let app = App::new(cfg)?;

    let listener = TcpListener::bind(app.cfg.listen)
        .await
        .with_context(|| format!("Port {} konnte nicht geöffnet werden", app.cfg.listen))?;
    tracing::info!(
        "Cache-Server auf {} | Cache: {} (max. {} MiB) | Slices: {} KiB",
        app.cfg.listen,
        cache_dir.display(),
        app.cfg.max_size_mb,
        app.cfg.slice_bytes() / 1024
    );

    tokio::spawn(evict::run_sweeper(app.clone()));
    tokio::spawn(evict::run_sampler(app.clone()));

    app.updater.on_start().await;
    tokio::spawn(app.updater.clone().run_scheduler());

    if !app.cfg.no_admin {
        let l = TcpListener::bind(app.cfg.admin_listen)
            .await
            .with_context(|| {
                format!(
                    "Admin-Port {} konnte nicht geöffnet werden",
                    app.cfg.admin_listen
                )
            })?;
        tracing::info!("Web-Interface auf http://{}/", app.cfg.admin_listen);
        tokio::spawn(admin::serve(app.clone(), l));
    }

    tokio::select! {
        _ = accept_loop(app.clone(), listener) => {}
        _ = shutdown_signal() => tracing::info!("Beende …"),
    }
    Ok(())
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

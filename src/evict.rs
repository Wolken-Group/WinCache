use crate::{
    proxy::App,
    stats::{now_secs, HistPoint, SweepInfo},
};
use std::{
    sync::{atomic::Ordering::Relaxed, Arc},
    time::Duration,
};

/// Aufräumen und Verdrängen (blockierend): veraltete Generationen/.part-Dateien entfernen,
/// danach die am längsten nicht genutzten Objekte löschen, bis der Cache unter 90 % des Limits liegt.
pub fn sweep(app: &App) -> SweepInfo {
    let store = &app.store;
    for o in store.scan() {
        store.clean_object(&o);
    }

    let all = store.scan();
    let mut total: u64 = all.iter().map(|o| o.disk_bytes).sum();
    let max = app.cfg.max_bytes();
    let now = now_secs();
    let (mut n_evicted, mut b_evicted) = (0u64, 0u64);

    if total > max {
        let target = max / 10 * 9;
        let mut cands: Vec<_> = all.iter().filter(|o| o.gen.is_some()).collect();
        cands.sort_by_key(|o| o.last_access);
        for o in cands {
            if total <= target {
                break;
            }
            if now.saturating_sub(o.last_access) < app.cfg.evict_grace_secs {
                continue; // vermutlich gerade in Benutzung
            }
            if std::fs::remove_dir_all(&o.dir).is_ok() {
                total = total.saturating_sub(o.disk_bytes);
                n_evicted += 1;
                b_evicted += o.disk_bytes;
            }
        }
        tracing::info!(
            "Verdrängung: {n_evicted} Objekte, {} MiB entfernt",
            b_evicted / 1024 / 1024
        );
    }

    app.refresh_usage();
    let info = SweepInfo {
        t: now,
        evicted_objects: n_evicted,
        evicted_bytes: b_evicted,
    };
    *app.stats.last_sweep.lock().unwrap() = Some(info);
    info
}

pub async fn run_sweeper(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(app.cfg.sweep_secs.max(1)));
    loop {
        tick.tick().await; // erster Tick sofort: ermittelt auch die Anfangsbelegung
        let a = app.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || sweep(&a)).await {
            tracing::warn!("Sweep fehlgeschlagen: {e}");
        }
    }
}

/// Zeichnet einmal pro Minute die Mengen auf (Verlauf im Web-Interface, 24 h im Speicher).
pub async fn run_sampler(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.tick().await;
    let (mut last_served, mut last_fetched) = (
        app.stats.bytes_served.load(Relaxed),
        app.stats.bytes_fetched.load(Relaxed),
    );
    loop {
        tick.tick().await;
        let (s, f) = (
            app.stats.bytes_served.load(Relaxed),
            app.stats.bytes_fetched.load(Relaxed),
        );
        app.stats.push_history(HistPoint {
            t: now_secs(),
            served: s.saturating_sub(last_served),
            fetched: f.saturating_sub(last_fetched),
        });
        last_served = s;
        last_fetched = f;
    }
}

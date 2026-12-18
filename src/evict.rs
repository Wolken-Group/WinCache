use crate::{metrics::SweepInfo, proxy::App, util::now_secs};
use std::{sync::Arc, time::Duration};

/// Aufräumen und Verdrängen (blockierend): veraltete Generationen/.part-Dateien entfernen,
/// danach die am längsten nicht genutzten Objekte löschen, bis der Cache unter 90 % des Limits liegt.
pub fn sweep(app: &App) -> SweepInfo {
    let snap = app.hub.get();
    let store = &app.store;
    // Ein einziger Durchlauf über die Platte: Aufräumen und Verdrängen rechnen mit den bereits ermittelten Größen.
    let mut all = store.scan();
    for o in &mut all {
        let freed = store.clean_object(o);
        o.disk_bytes = o.disk_bytes.saturating_sub(freed);
    }
    // Verzeichnisse ohne Metadaten, die gerade entfernt wurden, zählen nicht mehr mit
    all.retain(|o| o.gen.is_some() || o.disk_bytes > 0);
    let mut total: u64 = all.iter().map(|o| o.disk_bytes).sum();
    let max = snap.s.max_bytes();
    let now = now_secs();
    let (mut n_evicted, mut b_evicted) = (0u64, 0u64);
    let mut gone = std::collections::HashSet::new();

    if total > max {
        let target = max / 10 * 9;
        let mut cands: Vec<_> = all.iter().filter(|o| o.gen.is_some()).collect();
        cands.sort_by_key(|o| o.last_access);
        for o in cands {
            if total <= target {
                break;
            }
            if now.saturating_sub(o.last_access) < snap.s.evict_grace_secs {
                continue; // vermutlich gerade in Benutzung
            }
            if std::fs::remove_dir_all(&o.dir).is_ok() {
                store.forget(&o.key);
                gone.insert(o.key.clone());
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

    // Bestand ohne die verdrängten Objekte übernehmen, statt die Platte ein weiteres Mal abzusuchen
    all.retain(|o| !gone.contains(&o.key));
    app.set_usage(all);
    let info = SweepInfo {
        t: now,
        evicted_objects: n_evicted,
        evicted_bytes: b_evicted,
    };
    *app.metrics.last_sweep.lock().unwrap() = Some(info);
    info
}

pub async fn run_sweeper(app: Arc<App>) {
    loop {
        let a = app.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || sweep(&a)).await {
            tracing::warn!("Sweep fehlgeschlagen: {e}");
        }
        // Das Intervall kann im Web-Interface geändert werden und gilt ab dem nächsten Durchlauf.
        let secs = app.hub.get().s.sweep_secs.max(10);
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(secs)) => {}
            _ = app.shutdown.cancelled() => return,
        }
    }
}

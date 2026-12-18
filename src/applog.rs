//! Schreibt die Programmmeldungen (ab INFO) gesammelt in die Tabelle `app_log`.

use crate::{db::Db, setup::LogLine};
use std::time::Duration;
use tokio::sync::mpsc;

const BATCH: usize = 200;
const MAX_PENDING: usize = 2000;

pub async fn run_log_writer(mut rx: mpsc::Receiver<LogLine>, db: Db) {
    let mut pending: Vec<(std::time::SystemTime, LogLine)> = Vec::new();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut open = true;
    while open || !pending.is_empty() {
        tokio::select! {
            l = rx.recv(), if open => match l {
                Some(l) => {
                    if pending.len() < MAX_PENDING {
                        pending.push((std::time::SystemTime::now(), l));
                    }
                }
                None => open = false,
            },
            _ = tick.tick() => {}
        }
        if pending.is_empty() || (open && pending.len() < BATCH && !tick_due(&pending)) {
            continue;
        }
        let take = pending.len().min(BATCH * 5);
        match write(&db, &pending[..take]).await {
            Ok(()) => {
                pending.drain(..take);
            }
            Err(_) => {
                // Datenbank gerade nicht erreichbar: später noch einmal versuchen; beim Beenden aufgeben
                if !open {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    }
}

fn tick_due(p: &[(std::time::SystemTime, LogLine)]) -> bool {
    p.first()
        .and_then(|(t, _)| t.elapsed().ok())
        .is_some_and(|e| e >= Duration::from_secs(2))
}

async fn write(db: &Db, batch: &[(std::time::SystemTime, LogLine)]) -> anyhow::Result<()> {
    let c = db.get().await?;
    let ts: Vec<std::time::SystemTime> = batch.iter().map(|(t, _)| *t).collect();
    let lv: Vec<i16> = batch.iter().map(|(_, l)| l.level).collect();
    let tg: Vec<&str> = batch.iter().map(|(_, l)| l.target.as_str()).collect();
    let ms: Vec<&str> = batch.iter().map(|(_, l)| l.message.as_str()).collect();
    c.execute(
        "INSERT INTO app_log (ts, level, target, message)
         SELECT * FROM UNNEST($1::timestamptz[], $2::smallint[], $3::text[], $4::text[])",
        &[&ts, &lv, &tg, &ms],
    )
    .await?;
    Ok(())
}

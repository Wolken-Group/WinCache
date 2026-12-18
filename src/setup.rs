//! Start-Vorbereitung: Protokollierung (Datei mit Rotation, Konsole, Datenbank).

use anyhow::{Context, Result};
use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tracing_subscriber::EnvFilter;

const LOG_MAX_BYTES: u64 = 5 * 1024 * 1024;
const LOG_KEEP: usize = 3;

/// Logdatei, die ab `max` Bytes rotiert (wincache.log → .1 → .2 → .3).
pub struct RotatingFile {
    path: PathBuf,
    file: Option<File>,
    size: u64,
    max: u64,
    keep: usize,
}

fn numbered(path: &Path, n: usize) -> PathBuf {
    let mut s: OsString = path.as_os_str().to_owned();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

impl RotatingFile {
    pub fn open(path: &Path, max: u64, keep: usize) -> io::Result<Self> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path: path.to_owned(),
            file: Some(file),
            size,
            max,
            keep: keep.max(1),
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file = None; // unter Windows muss die Datei zum Umbenennen geschlossen sein
        for i in (1..self.keep).rev() {
            let from = numbered(&self.path, i);
            if from.exists() {
                let _ = fs::rename(&from, numbered(&self.path, i + 1));
            }
        }
        let _ = fs::rename(&self.path, numbered(&self.path, 1));
        self.file = Some(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?,
        );
        self.size = 0;
        Ok(())
    }
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.size > 0 && self.size + buf.len() as u64 > self.max {
            self.rotate()?;
        }
        let f = self
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("Logdatei geschlossen"))?;
        let n = f.write(buf)?;
        self.size += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

/// Eine Zeile für das Protokoll in der Datenbank (Tabelle app_log)
pub struct LogLine {
    pub level: i16,
    pub target: String,
    pub message: String,
}

struct DbLayer {
    tx: tokio::sync::mpsc::Sender<LogLine>,
}

struct MessageVisitor(String);

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
        if f.name() == "message" {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{v:?}");
        }
    }
    fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
        if f.name() == "message" {
            self.0.push_str(v);
        }
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for DbLayer {
    fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let meta = e.metadata();
        let level = match *meta.level() {
            tracing::Level::ERROR => 1,
            tracing::Level::WARN => 2,
            tracing::Level::INFO => 3,
            _ => return,
        };
        if !meta.target().starts_with("wincache") {
            return;
        }
        let mut v = MessageVisitor(String::new());
        e.record(&mut v);
        if v.0.is_empty() {
            return;
        }
        let mut message = v.0;
        if message.len() > 2000 {
            let mut cut = 2000;
            while !message.is_char_boundary(cut) {
                cut -= 1;
            }
            message.truncate(cut);
        }
        // Läuft die Datenbank nicht oder ist die Warteschlange voll, geht die Zeile nur hier verloren (die Datei hat sie).
        let _ = self.tx.try_send(LogLine {
            level,
            target: meta.target().to_string(),
            message,
        });
    }
}

/// Protokollierung: Datei `<data-dir>/wincache.log` (rotierend, immer), Konsole bzw. Journal (nicht unter Windows),
/// und Meldungen ab INFO für das Protokoll im Web-Interface (Datenbank). Gibt die Warteschlange für den
/// Datenbank-Schreiber zurück.
pub fn init_logging(data_dir: &Path) -> Result<tokio::sync::mpsc::Receiver<LogLine>> {
    use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, Layer};
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("wincache=info"));
    let path = data_dir.join("wincache.log");
    let w = RotatingFile::open(&path, LOG_MAX_BYTES, LOG_KEEP)
        .with_context(|| format!("Logdatei {} nicht beschreibbar", path.display()))?;
    let (tx, rx) = tokio::sync::mpsc::channel(4096);
    let file = tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .with_writer(Mutex::new(w));
    let console =
        (!cfg!(windows)).then(|| tracing_subscriber::fmt::layer().with_writer(io::stderr));
    tracing_subscriber::registry()
        .with(file.with_filter(filter.clone_filter()))
        .with(console.map(|c| c.with_filter(filter.clone_filter())))
        .with(DbLayer { tx }.with_filter(filter.clone_filter()))
        .init();
    Ok(rx)
}

trait CloneFilter {
    fn clone_filter(&self) -> EnvFilter;
}

impl CloneFilter for EnvFilter {
    fn clone_filter(&self) -> EnvFilter {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("wincache=info"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("wincache-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn log_rotation_keeps_limited_files() {
        let d = tmp("log");
        let p = d.join("w.log");
        let mut w = RotatingFile::open(&p, 100, 2).unwrap();
        for i in 0..20 {
            writeln!(w, "zeile {i:02} mit etwas füllung zum Rotieren").unwrap();
        }
        w.flush().unwrap();
        assert!(p.exists());
        assert!(numbered(&p, 1).exists());
        assert!(
            !numbered(&p, 3).exists(),
            "es dürfen nur {} Dateien rotiert bleiben",
            2
        );
        assert!(fs::metadata(&p).unwrap().len() <= 150);
        let _ = fs::remove_dir_all(&d);
    }
}

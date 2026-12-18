//! Start-Vorbereitung: Logdatei mit Rotation und Admin-Token-Datei.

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

pub fn init_logging(log_file: Option<&Path>) -> Result<()> {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("wincache=info"));
    match log_file {
        Some(p) => {
            let w = RotatingFile::open(p, LOG_MAX_BYTES, LOG_KEEP)
                .with_context(|| format!("Logdatei {} nicht beschreibbar", p.display()))?;
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_ansi(false)
                .with_writer(Mutex::new(w))
                .init();
        }
        None => tracing_subscriber::fmt().with_env_filter(filter).init(),
    }
    Ok(())
}

/// Admin-Token aus der Datei lesen oder beim ersten Start erzeugen.
pub fn load_or_create_token(path: &Path) -> Result<String> {
    if let Ok(t) = fs::read_to_string(path) {
        let t = t.trim().to_string();
        if !t.is_empty() {
            return Ok(t);
        }
    }
    let mut raw = [0u8; 24];
    getrandom::getrandom(&mut raw).map_err(|e| anyhow::anyhow!("Zufallsquelle: {e}"))?;
    let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("Token-Datei {} nicht beschreibbar", path.display()))?;
    f.write_all(token.as_bytes())?;
    f.write_all(b"\n")?;
    Ok(token)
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
    fn token_is_created_once_and_private() {
        let d = tmp("token");
        let p = d.join("admin-token");
        let a = load_or_create_token(&p).unwrap();
        assert_eq!(a.len(), 48);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(load_or_create_token(&p).unwrap(), a);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let _ = fs::remove_dir_all(&d);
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

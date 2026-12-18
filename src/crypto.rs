//! Schutz gespeicherter Geheimnisse (GitHub-Token, Proxy-Zugangsdaten, privater TLS-Schlüssel, Datenbankkennwort).
//!
//! Die Werte liegen verschlüsselt (AES-256-GCM) in der Datenbank bzw. in `database.json`. Der Schlüssel steht in der Datei
//! `secret.key` im Datenverzeichnis und ist nur für das Konto des Servers lesbar. Wer nur die Datenbank (oder eine
//! Sicherung davon) hat, kann die Geheimnisse damit nicht lesen.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::path::Path;

pub struct Vault {
    cipher: Aes256Gcm,
}

/// Datei nur für den Besitzer lesbar anlegen bzw. schreiben (Linux 0600; unter Windows gelten die Rechte des Ordners).
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all().ok();
    }
    std::fs::rename(&tmp, path)
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| anyhow!("Zufallsdaten nicht verfügbar: {e}"))?;
    Ok(b)
}

impl Vault {
    /// Schlüssel laden; fehlt die Datei, wird ein neuer erzeugt.
    pub fn open(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join("secret.key");
        let key = match std::fs::read_to_string(&path) {
            Ok(t) => {
                let raw = B64
                    .decode(t.trim())
                    .map_err(|_| anyhow!("{} ist beschädigt", path.display()))?;
                if raw.len() != 32 {
                    bail!("{} hat eine falsche Länge", path.display());
                }
                raw
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let raw = random_bytes::<32>()?;
                write_private(&path, B64.encode(raw).as_bytes())
                    .with_context(|| format!("{} konnte nicht angelegt werden", path.display()))?;
                raw.to_vec()
            }
            Err(e) => return Err(anyhow!("{} nicht lesbar: {e}", path.display())),
        };
        Ok(Self {
            cipher: Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("{e}"))?,
        })
    }

    #[cfg(test)]
    pub fn for_tests() -> Self {
        Self {
            cipher: Aes256Gcm::new_from_slice(&[7u8; 32]).unwrap(),
        }
    }

    /// Nonce (12 Byte) + Chiffrat.
    pub fn seal(&self, plain: &[u8]) -> Result<Vec<u8>> {
        let nonce = random_bytes::<12>()?;
        let ct = self
            .cipher
            .encrypt(Nonce::from_slice(&nonce), plain)
            .map_err(|_| anyhow!("Verschlüsselung fehlgeschlagen"))?;
        let mut out = nonce.to_vec();
        out.extend(ct);
        Ok(out)
    }

    pub fn open_sealed(&self, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() < 12 + 16 {
            bail!("Geschützter Wert ist beschädigt");
        }
        let (nonce, ct) = data.split_at(12);
        self.cipher
            .decrypt(Nonce::from_slice(nonce), ct)
            .map_err(|_| {
                anyhow!("Geschützter Wert nicht lesbar (Schlüsseldatei secret.key gehört zu einer anderen Installation?)")
            })
    }

    pub fn seal_text(&self, plain: &str) -> Result<String> {
        Ok(B64.encode(self.seal(plain.as_bytes())?))
    }

    pub fn open_text(&self, text: &str) -> Result<String> {
        let raw = B64
            .decode(text.trim())
            .map_err(|_| anyhow!("Geschützter Wert ist beschädigt"))?;
        String::from_utf8(self.open_sealed(&raw)?)
            .map_err(|_| anyhow!("Geschützter Wert ist beschädigt"))
    }
}

pub fn random_token() -> Result<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    Ok(URL_SAFE_NO_PAD.encode(random_bytes::<32>()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open() {
        let v = Vault::for_tests();
        let t = v.seal_text("geheim").unwrap();
        assert!(!t.contains("geheim"));
        assert_eq!(v.open_text(&t).unwrap(), "geheim");
        assert_ne!(
            v.seal_text("geheim").unwrap(),
            t,
            "jede Verschlüsselung nutzt eine neue Nonce"
        );
        let mut raw = v.seal(b"x").unwrap();
        *raw.last_mut().unwrap() ^= 1;
        assert!(v.open_sealed(&raw).is_err(), "Manipulation wird erkannt");
        assert!(v.open_sealed(b"kurz").is_err());
    }

    #[test]
    fn key_file_is_created_and_reused() {
        let dir = std::env::temp_dir().join(format!("wc-crypto-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = Vault::open(&dir).unwrap();
        let sealed = a.seal_text("abc").unwrap();
        let b = Vault::open(&dir).unwrap();
        assert_eq!(b.open_text(&sealed).unwrap(), "abc");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("secret.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

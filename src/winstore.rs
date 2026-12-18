//! Zertifikat aus dem Windows-Zertifikatsspeicher des Computers (LocalMachine\My).
//!
//! Der private Schlüssel bleibt im Speicher (CNG/KSP, auch nicht exportierbar): WinCache liest nur die öffentlichen
//! Zertifikate und lässt Signaturen für den TLS-Handshake von Windows (NCryptSignHash) erzeugen. Das Dienstkonto
//! („Lokaler Dienst“) braucht dafür Leserecht auf der Schlüsseldatei; das richtet `grant-cert-key.ps1` ein.
//!
//! Die Auswahl des Zertifikats und der Aufbau der Kette (`tls::pick_store_cert`) sind plattformunabhängig und werden
//! auch unter Linux getestet; hier stehen nur der Zugriff auf den Speicher und die Signatur.

#![cfg_attr(not(windows), allow(dead_code))]

use anyhow::{anyhow, bail, Result};
use rustls::{
    sign::{Signer, SigningKey},
    SignatureAlgorithm, SignatureScheme,
};
use std::sync::Arc;

/// Zertifikate des Computers: `my` = Zertifikate mit privatem Schlüssel aus „Eigene Zertifikate“, `pool` = alle
/// weiteren (Zwischenzertifizierungsstellen und „Eigene Zertifikate“) zum Aufbau der Kette.
pub struct StoreData {
    pub my: Vec<Vec<u8>>,
    pub pool: Vec<Vec<u8>>,
}

/// ECDSA-Signatur im Format r||s (Windows) in ASN.1 DER (TLS) umwandeln.
pub fn ecdsa_raw_to_der(raw: &[u8]) -> Vec<u8> {
    fn int(v: &[u8]) -> Vec<u8> {
        let mut v = v;
        while v.len() > 1 && v[0] == 0 {
            v = &v[1..];
        }
        let mut out = Vec::with_capacity(v.len() + 1);
        if v.first().is_some_and(|b| b & 0x80 != 0) {
            out.push(0);
        }
        out.extend_from_slice(v);
        out
    }
    fn len(n: usize, out: &mut Vec<u8>) {
        if n < 0x80 {
            out.push(n as u8);
        } else {
            out.extend_from_slice(&[0x81, n as u8]);
        }
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    let (r, s) = (int(r), int(s));
    let mut body = vec![0x02];
    len(r.len(), &mut body);
    body.extend_from_slice(&r);
    body.push(0x02);
    len(s.len(), &mut body);
    body.extend_from_slice(&s);
    let mut out = vec![0x30];
    len(body.len(), &mut out);
    out.extend_from_slice(&body);
    out
}

/// Art des Schlüssels eines Zertifikats und die dazu passenden TLS-Signaturverfahren (in unserer Reihenfolge).
fn schemes_for(der: &[u8]) -> Result<(SignatureAlgorithm, &'static [SignatureScheme])> {
    use SignatureScheme::{
        ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384,
        RSA_PKCS1_SHA512, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512,
    };
    const RSA: &[SignatureScheme] = &[
        RSA_PSS_SHA256,
        RSA_PSS_SHA384,
        RSA_PSS_SHA512,
        RSA_PKCS1_SHA256,
        RSA_PKCS1_SHA384,
        RSA_PKCS1_SHA512,
    ];
    const P256: &[SignatureScheme] = &[ECDSA_NISTP256_SHA256];
    const P384: &[SignatureScheme] = &[ECDSA_NISTP384_SHA384];
    let (_, c) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| anyhow!("Zertifikat nicht lesbar: {e}"))?;
    let spki = c.public_key();
    match spki.algorithm.algorithm.to_id_string().as_str() {
        "1.2.840.113549.1.1.1" => Ok((SignatureAlgorithm::RSA, RSA)),
        "1.2.840.10045.2.1" => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string());
            match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => Ok((SignatureAlgorithm::ECDSA, P256)),
                Some("1.3.132.0.34") => Ok((SignatureAlgorithm::ECDSA, P384)),
                _ => bail!("Die Kurve des ECDSA-Schlüssels wird nicht unterstützt (unterstützt: P-256 und P-384)"),
            }
        }
        _ => bail!("Der Schlüsseltyp des Zertifikats wird nicht unterstützt (unterstützt: RSA, ECDSA P-256/P-384)"),
    }
}

#[cfg(not(windows))]
pub fn read_store() -> Result<StoreData> {
    bail!("Der Windows-Zertifikatsspeicher steht nur unter Windows zur Verfügung")
}

#[cfg(not(windows))]
pub fn open_key(_der: &[u8]) -> Result<Arc<dyn SigningKey>> {
    bail!("Der Windows-Zertifikatsspeicher steht nur unter Windows zur Verfügung")
}

#[cfg(windows)]
pub use imp::{open_key, read_store};

/// Hash für die Signatur
#[derive(Clone, Copy, Debug)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    fn digest(self, msg: &[u8]) -> Vec<u8> {
        use sha2::{Digest, Sha256, Sha384, Sha512};
        match self {
            Hash::Sha256 => Sha256::digest(msg).to_vec(),
            Hash::Sha384 => Sha384::digest(msg).to_vec(),
            Hash::Sha512 => Sha512::digest(msg).to_vec(),
        }
    }
}

/// Verfahren, Hash und Padding eines TLS-Signaturschemas
#[derive(Clone, Copy, Debug)]
enum Padding {
    Pkcs1(Hash),
    Pss(Hash),
    Ecdsa(Hash),
}

fn padding_of(s: SignatureScheme) -> Option<Padding> {
    use SignatureScheme::*;
    Some(match s {
        RSA_PKCS1_SHA256 => Padding::Pkcs1(Hash::Sha256),
        RSA_PKCS1_SHA384 => Padding::Pkcs1(Hash::Sha384),
        RSA_PKCS1_SHA512 => Padding::Pkcs1(Hash::Sha512),
        RSA_PSS_SHA256 => Padding::Pss(Hash::Sha256),
        RSA_PSS_SHA384 => Padding::Pss(Hash::Sha384),
        RSA_PSS_SHA512 => Padding::Pss(Hash::Sha512),
        ECDSA_NISTP256_SHA256 => Padding::Ecdsa(Hash::Sha256),
        ECDSA_NISTP384_SHA384 => Padding::Ecdsa(Hash::Sha384),
        _ => return None,
    })
}

/// Signiert eine fertige Hash-Summe mit dem Schlüssel des Speichers.
trait RawSigner: Send + Sync + std::fmt::Debug {
    fn sign_hash(&self, pad: Padding, hash: &[u8]) -> Result<Vec<u8>>;
}

#[derive(Debug)]
struct StoreKey {
    raw: Arc<dyn RawSigner>,
    algorithm: SignatureAlgorithm,
    schemes: &'static [SignatureScheme],
}

#[derive(Debug)]
struct StoreSigner {
    raw: Arc<dyn RawSigner>,
    scheme: SignatureScheme,
    pad: Padding,
}

impl SigningKey for StoreKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = self.schemes.iter().find(|s| offered.contains(s))?;
        Some(Box::new(StoreSigner {
            raw: self.raw.clone(),
            scheme: *scheme,
            pad: padding_of(*scheme)?,
        }))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

impl Signer for StoreSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        let h = match self.pad {
            Padding::Pkcs1(h) | Padding::Pss(h) | Padding::Ecdsa(h) => h,
        };
        self.raw
            .sign_hash(self.pad, &h.digest(message))
            .map_err(|e| rustls::Error::General(format!("{e:#}")))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::{ffi::c_void, ptr, sync::Mutex};
    use windows_sys::Win32::Security::Cryptography as W;

    const MY: &str = "My";
    const CA: &str = "CA";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Geöffneter Systemspeicher des Computers (schreibgeschützt)
    struct Store(W::HCERTSTORE);

    impl Store {
        fn open(name: &str) -> Result<Self> {
            let n = wide(name);
            // SAFETY: n ist nullterminiert und lebt bis nach dem Aufruf.
            let h = unsafe {
                W::CertOpenStore(
                    W::CERT_STORE_PROV_SYSTEM_W,
                    0,
                    0,
                    W::CERT_SYSTEM_STORE_LOCAL_MACHINE
                        | W::CERT_STORE_OPEN_EXISTING_FLAG
                        | W::CERT_STORE_READONLY_FLAG,
                    n.as_ptr().cast(),
                )
            };
            if h.is_null() {
                bail!(
                    "Der Zertifikatsspeicher „{name}“ des Computers konnte nicht geöffnet werden ({})",
                    std::io::Error::last_os_error()
                );
            }
            Ok(Self(h))
        }

        /// Alle Zertifikate (DER) und ob ein privater Schlüssel verknüpft ist.
        fn certs(&self) -> Vec<(Vec<u8>, bool)> {
            let mut out = Vec::new();
            let mut prev: *const W::CERT_CONTEXT = ptr::null();
            loop {
                // SAFETY: prev ist null oder der vorige Kontext dieser Aufzählung (wird von der API freigegeben).
                let cur = unsafe { W::CertEnumCertificatesInStore(self.0, prev) };
                if cur.is_null() {
                    break;
                }
                // SAFETY: cur ist ein gültiger Kontext bis zum nächsten Aufruf.
                let (der, has_key) = unsafe {
                    let c = &*cur;
                    let der = std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize)
                        .to_vec();
                    let mut n = 0u32;
                    let has = W::CertGetCertificateContextProperty(
                        cur,
                        W::CERT_KEY_PROV_INFO_PROP_ID,
                        ptr::null_mut(),
                        &mut n,
                    ) != 0;
                    (der, has)
                };
                out.push((der, has_key));
                prev = cur;
            }
            out
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            // SAFETY: gültiges Handle, genau einmal geschlossen.
            unsafe { W::CertCloseStore(self.0, 0) };
        }
    }

    pub fn read_store() -> Result<StoreData> {
        let my_store = Store::open(MY)?;
        let mut my = Vec::new();
        let mut pool = Vec::new();
        for (der, has_key) in my_store.certs() {
            if has_key {
                my.push(der.clone());
            }
            pool.push(der);
        }
        // Zwischenzertifizierungsstellen: fehlt der Speicher oder ist er leer, ist das kein Fehler.
        if let Ok(ca) = Store::open(CA) {
            pool.extend(ca.certs().into_iter().map(|(d, _)| d));
        }
        Ok(StoreData { my, pool })
    }

    /// Schlüsselgriff (CNG). Wird beim Beenden freigegeben.
    struct CngKey {
        handle: usize,
        /// Schlüsselgriff nur freigeben, wenn Windows das verlangt hat
        free: bool,
        lock: Mutex<()>,
    }

    // SAFETY: CNG-Schlüsselgriffe dürfen von mehreren Threads benutzt werden; Signaturen werden zusätzlich
    // über `lock` nacheinander ausgeführt.
    unsafe impl Send for CngKey {}
    unsafe impl Sync for CngKey {}

    impl std::fmt::Debug for CngKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("CngKey")
        }
    }

    impl Drop for CngKey {
        fn drop(&mut self) {
            if self.free {
                // SAFETY: Griff stammt aus CryptAcquireCertificatePrivateKey und wird einmal freigegeben.
                unsafe { W::NCryptFreeObject(self.handle) };
            }
        }
    }

    fn hash_name(h: Hash) -> Vec<u16> {
        wide(match h {
            Hash::Sha256 => "SHA256",
            Hash::Sha384 => "SHA384",
            Hash::Sha512 => "SHA512",
        })
    }

    fn hash_len(h: Hash) -> u32 {
        match h {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    impl RawSigner for CngKey {
        fn sign_hash(&self, pad: Padding, hash: &[u8]) -> Result<Vec<u8>> {
            let _g = self.lock.lock().unwrap();
            let (alg, h) = match pad {
                Padding::Pkcs1(h) | Padding::Pss(h) | Padding::Ecdsa(h) => (hash_name(h), h),
            };
            let pkcs1 = W::BCRYPT_PKCS1_PADDING_INFO {
                pszAlgId: alg.as_ptr(),
            };
            let pss = W::BCRYPT_PSS_PADDING_INFO {
                pszAlgId: alg.as_ptr(),
                cbSalt: hash_len(h),
            };
            let (info, flags): (*const c_void, u32) = match pad {
                Padding::Pkcs1(_) => ((&raw const pkcs1).cast(), W::NCRYPT_PAD_PKCS1_FLAG),
                Padding::Pss(_) => ((&raw const pss).cast(), W::NCRYPT_PAD_PSS_FLAG),
                Padding::Ecdsa(_) => (ptr::null(), 0),
            };
            let mut size = 0u32;
            // SAFETY: Zeiger gelten für die Dauer des Aufrufs; erst die Größe erfragen, dann signieren.
            let rc = unsafe {
                W::NCryptSignHash(
                    self.handle,
                    info,
                    hash.as_ptr(),
                    hash.len() as u32,
                    ptr::null_mut(),
                    0,
                    &mut size,
                    flags,
                )
            };
            if rc != 0 {
                bail!("Signatur mit dem Schlüssel des Zertifikatsspeichers fehlgeschlagen (0x{rc:08X})");
            }
            let mut sig = vec![0u8; size as usize];
            // SAFETY: wie oben; sig hat die erfragte Größe.
            let rc = unsafe {
                W::NCryptSignHash(
                    self.handle,
                    info,
                    hash.as_ptr(),
                    hash.len() as u32,
                    sig.as_mut_ptr(),
                    size,
                    &mut size,
                    flags,
                )
            };
            if rc != 0 {
                bail!("Signatur mit dem Schlüssel des Zertifikatsspeichers fehlgeschlagen (0x{rc:08X})");
            }
            sig.truncate(size as usize);
            Ok(match pad {
                Padding::Ecdsa(_) => ecdsa_raw_to_der(&sig),
                _ => sig,
            })
        }
    }

    /// Privaten Schlüssel zum Zertifikat öffnen (Zertifikat wird im Speicher über seine DER-Form gefunden).
    pub fn open_key(der: &[u8]) -> Result<Arc<dyn SigningKey>> {
        let (algorithm, schemes) = schemes_for(der)?;
        let store = Store::open(MY)?;
        let mut prev: *const W::CERT_CONTEXT = ptr::null();
        loop {
            // SAFETY: siehe Store::certs
            let cur = unsafe { W::CertEnumCertificatesInStore(store.0, prev) };
            if cur.is_null() {
                bail!("Das Zertifikat ist im Zertifikatsspeicher nicht mehr vorhanden");
            }
            // SAFETY: cur ist gültig bis zum nächsten Aufruf.
            let same = unsafe {
                let c = &*cur;
                std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize) == der
            };
            if !same {
                prev = cur;
                continue;
            }
            let mut handle = 0usize;
            let mut spec = 0u32;
            let mut free = 0i32;
            // SAFETY: Ausgabeparameter zeigen auf lokale Variablen.
            let ok = unsafe {
                W::CryptAcquireCertificatePrivateKey(
                    cur,
                    W::CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG | W::CRYPT_ACQUIRE_SILENT_FLAG,
                    ptr::null(),
                    &mut handle,
                    &mut spec,
                    &mut free,
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: cur wird nicht mehr gebraucht (die Aufzählung wird beendet).
                unsafe { W::CertFreeCertificateContext(cur) };
                bail!(
                    "Auf den privaten Schlüssel des Zertifikats kann nicht zugegriffen werden ({err}). \
                     Das Dienstkonto „Lokaler Dienst“ braucht Leserecht auf dem Schlüssel: \
                     grant-cert-key.ps1 im Installationsordner als Administrator ausführen."
                );
            }
            // Der Griff ist unabhängig vom Zertifikatskontext; die Aufzählung wird beendet.
            // SAFETY: cur wird nicht mehr gebraucht.
            unsafe { W::CertFreeCertificateContext(cur) };
            let key = CngKey {
                handle,
                free: free != 0,
                lock: Mutex::new(()),
            };
            return Ok(Arc::new(StoreKey {
                raw: Arc::new(key),
                algorithm,
                schemes,
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ecdsa_der_conversion() {
        // r hat das oberste Bit gesetzt (führende Null nötig), s beginnt mit Nullbytes (werden entfernt)
        let mut raw = vec![0u8; 64];
        raw[0] = 0x80;
        raw[31] = 1;
        raw[32] = 0;
        raw[33] = 0;
        raw[63] = 2;
        let der = ecdsa_raw_to_der(&raw);
        assert_eq!(der[0], 0x30);
        assert_eq!(der[2], 0x02);
        assert_eq!(der[3], 33);
        assert_eq!(der[4], 0);
        assert_eq!(der[5], 0x80);
        let off = 4 + 33;
        assert_eq!(der[off], 0x02);
        // s: die führenden Nullbytes sind entfernt
        assert_eq!(*der.last().unwrap(), 2);
        assert_eq!(der[1] as usize, der.len() - 2);
        // gültiges DER, von ring lesbar: r und s sind positive Zahlen
        let r_len = der[3] as usize;
        let s_len = der[off + 1] as usize;
        assert_eq!(2 + 2 + r_len + 2 + s_len, der.len());
    }

    #[test]
    fn schemes_by_key_type() {
        let ec = crate::tls::generate_self_signed(&["a.example".into()], 5).unwrap();
        let (alg, sch) = schemes_for(&ec.chain[0]).unwrap();
        assert_eq!(alg, SignatureAlgorithm::ECDSA);
        assert_eq!(sch, &[SignatureScheme::ECDSA_NISTP384_SHA384]);
    }

    #[cfg(not(windows))]
    #[test]
    fn store_unavailable_off_windows() {
        assert!(read_store().is_err());
    }
}

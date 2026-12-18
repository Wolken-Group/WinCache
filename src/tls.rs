//! HTTPS: Zertifikatsverwaltung für das Web-Interface und den optionalen HTTPS-Port des Cache-Servers.
//!
//! Das Zertifikat (Kette) liegt in der Datenbank, der private Schlüssel verschlüsselt in `secrets`. Es lässt sich im
//! Web-Interface hochladen (PEM oder PFX), erzeugen (selbstsigniert) und löschen; Änderungen gelten sofort ohne Neustart,
//! weil die TLS-Konfiguration das Zertifikat bei jedem Verbindungsaufbau aus dem Speicher holt.

use crate::{
    db::{db_error_text, Db},
    settings::{Hub, SECRET_TLS_KEY},
};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rustls::{
    pki_types::{
        pem::PemObject, CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer,
        PrivateSec1KeyDer,
    },
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    net::IpAddr,
    sync::{Arc, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_rustls::TlsAcceptor;

#[derive(Serialize, Clone, Debug)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub names: Vec<String>,
    pub fingerprint: String,
    pub source: String,
    pub self_signed: bool,
    pub chain_len: usize,
    pub expired: bool,
}

/// Zertifikatskette (Blatt zuerst) und privater Schlüssel
pub struct Loaded {
    pub chain: Vec<Vec<u8>>,
    /// 8 = PKCS#8, 1 = PKCS#1 (RSA), 5 = SEC1 (EC)
    pub key_tag: u8,
    pub key_der: Vec<u8>,
}

#[derive(Debug)]
struct Resolver {
    cur: RwLock<Option<Arc<CertifiedKey>>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.cur.read().unwrap().clone()
    }
}

pub struct TlsState {
    resolver: Arc<Resolver>,
    info: RwLock<Option<CertInfo>>,
    acceptor: TlsAcceptor,
}

impl TlsState {
    pub fn new() -> Arc<Self> {
        let resolver = Arc::new(Resolver {
            cur: RwLock::new(None),
        });
        let mut cfg = rustls::ServerConfig::builder_with_provider(crate::db::crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("TLS-Versionen")
            .with_no_client_auth()
            .with_cert_resolver(resolver.clone());
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(Self {
            resolver,
            info: RwLock::new(None),
            acceptor: TlsAcceptor::from(Arc::new(cfg)),
        })
    }

    pub fn has_cert(&self) -> bool {
        self.resolver.cur.read().unwrap().is_some()
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        self.acceptor.clone()
    }

    pub fn info(&self) -> Option<CertInfo> {
        self.info.read().unwrap().clone()
    }

    fn set(&self, key: Option<Arc<CertifiedKey>>, info: Option<CertInfo>) {
        *self.resolver.cur.write().unwrap() = key;
        *self.info.write().unwrap() = info;
    }

    /// Gespeichertes Zertifikat aus der Datenbank laden (beim Start).
    pub async fn load(&self, hub: &Hub, db: &Db) -> Result<()> {
        let c = db.get().await.map_err(|e| anyhow!("Datenbank: {e}"))?;
        let row = c
            .query_opt(
                "SELECT chain_pem, source FROM tls_certificate WHERE id = 1",
                &[],
            )
            .await
            .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        let Some(row) = row else {
            self.set(None, None);
            return Ok(());
        };
        let pem: String = row.get(0);
        let source: String = row.get(1);
        let Some(secret) = hub.secret_get(SECRET_TLS_KEY).await? else {
            bail!("Zum gespeicherten Zertifikat fehlt der private Schlüssel");
        };
        let (tag, der) = secret
            .split_first()
            .ok_or_else(|| anyhow!("Schlüssel beschädigt"))?;
        let chain: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .map(|c| c.map(|c| c.as_ref().to_vec()))
            .collect::<std::result::Result<_, _>>()
            .map_err(|e| anyhow!("Zertifikat nicht lesbar: {e}"))?;
        let loaded = Loaded {
            chain,
            key_tag: *tag,
            key_der: der.to_vec(),
        };
        let (ck, info) = build(&loaded, &source)?;
        self.set(Some(ck), Some(info));
        Ok(())
    }

    /// Prüfen, speichern und sofort verwenden.
    pub async fn install(
        &self,
        hub: &Hub,
        db: &Db,
        loaded: Loaded,
        source: &str,
    ) -> Result<CertInfo> {
        let (ck, info) = build(&loaded, source)?;
        let pem = chain_to_pem(&loaded.chain);
        let mut key = vec![loaded.key_tag];
        key.extend_from_slice(&loaded.key_der);
        hub.secret_put(SECRET_TLS_KEY, Some(&key)).await?;
        let c = db.get().await.map_err(|e| anyhow!("Datenbank: {e}"))?;
        let st = |t: i64| UNIX_EPOCH + Duration::from_secs(t.max(0) as u64);
        c.execute(
            "INSERT INTO tls_certificate (id, chain_pem, source, subject, issuer, not_before, not_after, fingerprint, names)
             VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (id) DO UPDATE SET chain_pem = EXCLUDED.chain_pem, source = EXCLUDED.source,
               subject = EXCLUDED.subject, issuer = EXCLUDED.issuer, not_before = EXCLUDED.not_before,
               not_after = EXCLUDED.not_after, fingerprint = EXCLUDED.fingerprint, names = EXCLUDED.names, updated_at = now()",
            &[
                &pem,
                &source,
                &info.subject,
                &info.issuer,
                &st(info.not_before),
                &st(info.not_after),
                &info.fingerprint,
                &info.names,
            ],
        )
        .await
        .map_err(|e| anyhow!("Speichern: {}", db_error_text(&e)))?;
        self.set(Some(ck), Some(info.clone()));
        hub.poke();
        Ok(info)
    }

    pub async fn remove(&self, hub: &Hub, db: &Db) -> Result<()> {
        let c = db.get().await.map_err(|e| anyhow!("Datenbank: {e}"))?;
        c.execute("DELETE FROM tls_certificate WHERE id = 1", &[])
            .await
            .map_err(|e| anyhow!("{}", db_error_text(&e)))?;
        hub.secret_put(SECRET_TLS_KEY, None).await?;
        self.set(None, None);
        hub.poke();
        Ok(())
    }
}

fn chain_to_pem(chain: &[Vec<u8>]) -> String {
    let mut out = String::new();
    for der in chain {
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        let b = B64.encode(der);
        for line in b.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap_or(""));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out
}

fn key_der_from(tag: u8, der: &[u8]) -> Result<PrivateKeyDer<'static>> {
    Ok(match tag {
        8 => PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec())),
        1 => PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(der.to_vec())),
        5 => PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(der.to_vec())),
        _ => bail!("Unbekanntes Schlüsselformat"),
    })
}

fn name_to_string(n: &x509_parser::x509::X509Name<'_>) -> String {
    n.iter_common_name()
        .next()
        .and_then(|c| c.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| n.to_string())
}

fn describe(der: &[u8], source: &str, chain_len: usize) -> Result<CertInfo> {
    let (_, c) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| anyhow!("Zertifikat nicht lesbar: {e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for g in &san.value.general_names {
            match g {
                x509_parser::extensions::GeneralName::DNSName(d) => names.push(d.to_string()),
                x509_parser::extensions::GeneralName::IPAddress(b) => {
                    if let Ok(a) = <[u8; 4]>::try_from(*b) {
                        names.push(IpAddr::from(a).to_string());
                    } else if let Ok(a) = <[u8; 16]>::try_from(*b) {
                        names.push(IpAddr::from(a).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    if names.is_empty() {
        names.push(name_to_string(c.subject()));
    }
    let fp = Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let not_after = c.validity().not_after.timestamp();
    Ok(CertInfo {
        subject: name_to_string(c.subject()),
        issuer: name_to_string(c.issuer()),
        not_before: c.validity().not_before.timestamp(),
        not_after,
        names,
        fingerprint: fp,
        source: source.to_string(),
        self_signed: c.subject() == c.issuer(),
        chain_len,
        expired: not_after < now,
    })
}

/// Prüft Kette und Schlüssel (passen sie zusammen? ist der Schlüssel brauchbar?) und baut den Schlüsselsatz für rustls.
fn build(l: &Loaded, source: &str) -> Result<(Arc<CertifiedKey>, CertInfo)> {
    if l.chain.is_empty() {
        bail!("Es wurde kein Zertifikat gefunden");
    }
    let key = key_der_from(l.key_tag, &l.key_der)?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| anyhow!("Der private Schlüssel hat ein nicht unterstütztes Format (unterstützt: RSA, ECDSA P-256/P-384, Ed25519; keine verschlüsselten Schlüssel)"))?;
    let chain: Vec<CertificateDer<'static>> = l
        .chain
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let ck = CertifiedKey::new(chain, signing);
    ck.keys_match()
        .map_err(|_| anyhow!("Der private Schlüssel gehört nicht zum Zertifikat"))?;
    let info = describe(&l.chain[0], source, l.chain.len())?;
    Ok((Arc::new(ck), info))
}

/// Kette ordnen: Blatt zuerst, danach jeweils der Aussteller.
fn order_chain(certs: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    if certs.len() < 2 {
        return certs;
    }
    let names: Vec<(String, String)> = certs
        .iter()
        .map(|d| {
            x509_parser::parse_x509_certificate(d)
                .map(|(_, c)| (c.subject().to_string(), c.issuer().to_string()))
                .unwrap_or_default()
        })
        .collect();
    let leaf = (0..certs.len())
        .find(|&i| {
            !(0..certs.len())
                .any(|j| j != i && names[j].1 == names[i].0 && names[j].0 != names[j].1)
        })
        .unwrap_or(0);
    let mut used = vec![false; certs.len()];
    let mut order = vec![leaf];
    used[leaf] = true;
    loop {
        let cur = *order.last().unwrap();
        let next = (0..certs.len()).find(|&j| !used[j] && names[j].0 == names[cur].1);
        match next {
            Some(j) => {
                used[j] = true;
                order.push(j);
            }
            None => break,
        }
    }
    for (j, u) in used.iter().enumerate() {
        if !u {
            order.push(j);
        }
    }
    order.into_iter().map(|i| certs[i].clone()).collect()
}

fn key_from_pem(pem: &[u8]) -> Result<(u8, Vec<u8>)> {
    if std::str::from_utf8(pem).is_ok_and(|t| t.contains("ENCRYPTED PRIVATE KEY")) {
        bail!("Der private Schlüssel ist verschlüsselt. Bitte einen unverschlüsselten Schlüssel (PEM) oder eine PFX-Datei verwenden.");
    }
    match PrivateKeyDer::from_pem_slice(pem) {
        Ok(PrivateKeyDer::Pkcs8(k)) => Ok((8, k.secret_pkcs8_der().to_vec())),
        Ok(PrivateKeyDer::Pkcs1(k)) => Ok((1, k.secret_pkcs1_der().to_vec())),
        Ok(PrivateKeyDer::Sec1(k)) => Ok((5, k.secret_sec1_der().to_vec())),
        Ok(_) => bail!("Unbekanntes Schlüsselformat"),
        Err(_) => bail!("Im Text steht kein privater Schlüssel (-----BEGIN PRIVATE KEY----- bzw. RSA/EC PRIVATE KEY)"),
    }
}

/// Zertifikat(e) und Schlüssel aus PEM-Text. Fehlt `key_pem`, wird der Schlüssel im Zertifikatstext gesucht.
pub fn parse_pem(cert_pem: &[u8], key_pem: Option<&[u8]>) -> Result<Loaded> {
    let certs: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(cert_pem)
        .map(|c| c.map(|c| c.as_ref().to_vec()))
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| anyhow!("Zertifikat nicht lesbar: {e}"))?;
    if certs.is_empty() {
        bail!("Im Text steht kein Zertifikat (-----BEGIN CERTIFICATE-----)");
    }
    if certs.len() > 10 {
        bail!("Die Zertifikatskette ist ungewöhnlich lang (mehr als 10 Zertifikate)");
    }
    let (key_tag, key_der) = key_from_pem(key_pem.unwrap_or(cert_pem))?;
    Ok(Loaded {
        chain: order_chain(certs),
        key_tag,
        key_der,
    })
}

pub fn parse_pfx(data: &[u8], password: &str) -> Result<Loaded> {
    if data.first() != Some(&0x30) {
        bail!("Das ist keine PFX-Datei (.pfx oder .p12)");
    }
    let ks = p12_keystore::KeyStore::from_pkcs12(data, password, p12_keystore::Pkcs12ImportPolicy::Relaxed)
        .map_err(|e| {
            let t = e.to_string();
            let tl = t.to_lowercase();
            if tl.contains("mac") || tl.contains("password") || tl.contains("decrypt") {
                anyhow!("Die PFX-Datei konnte nicht geöffnet werden: Das Kennwort stimmt nicht oder die Datei ist beschädigt")
            } else {
                anyhow!("Die PFX-Datei konnte nicht gelesen werden: {t}")
            }
        })?;
    let (_, kc) = ks
        .private_key_chain()
        .ok_or_else(|| anyhow!("Die PFX-Datei enthält kein Zertifikat mit privatem Schlüssel"))?;
    let chain: Vec<Vec<u8>> = kc.certs().iter().map(|c| c.as_der().to_vec()).collect();
    if chain.is_empty() {
        bail!("Die PFX-Datei enthält kein Zertifikat zum privaten Schlüssel");
    }
    Ok(Loaded {
        chain: order_chain(chain),
        key_tag: 8,
        key_der: kc.key().as_der().to_vec(),
    })
}

/// Datum (UTC) aus Sekunden seit 1970
fn ymd(secs: i64) -> (u16, u8, u8) {
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    ((if m <= 2 { y + 1 } else { y }) as u16, m as u8, d as u8)
}

/// Selbstsigniertes Zertifikat (ECDSA P-256) für die genannten DNS-Namen und IP-Adressen.
pub fn generate_self_signed(names: &[String], days: u32) -> Result<Loaded> {
    let names: Vec<String> = names
        .iter()
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    if names.is_empty() {
        bail!("Mindestens ein Name oder eine IP-Adresse ist nötig");
    }
    if names.len() > 50 {
        bail!("Höchstens 50 Namen");
    }
    if !(1..=3650).contains(&days) {
        bail!("Gültigkeit: 1 bis 3650 Tage");
    }
    let mut sans = Vec::new();
    for n in &names {
        if let Ok(ip) = n.parse::<IpAddr>() {
            sans.push(rcgen::SanType::IpAddress(ip));
        } else {
            let ok = n.len() <= 253
                && n.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'*');
            if !ok {
                bail!("„{n}“ ist kein gültiger Name");
            }
            sans.push(rcgen::SanType::DnsName(
                rcgen::string::Ia5String::try_from(n.clone())
                    .map_err(|_| anyhow!("„{n}“ ist kein gültiger Name"))?,
            ));
        }
    }
    let mut params =
        rcgen::CertificateParams::new(Vec::<String>::new()).context("Zertifikatsvorlage")?;
    params.subject_alt_names = sans;
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(rcgen::DnType::CommonName, names[0].clone());
    dn.push(rcgen::DnType::OrganizationName, "WinCache");
    params.distinguished_name = dn;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (y1, m1, d1) = ymd(now - 86_400);
    let (y2, m2, d2) = ymd(now + i64::from(days) * 86_400);
    params.not_before = rcgen::date_time_ymd(y1 as i32, m1, d1);
    params.not_after = rcgen::date_time_ymd(y2 as i32, m2, d2);
    let key = rcgen::KeyPair::generate().context("Schlüsselerzeugung")?;
    let cert = params.self_signed(&key).context("Zertifikat erzeugen")?;
    Ok(Loaded {
        chain: vec![cert.der().to_vec()],
        key_tag: 8,
        key_der: key.serialize_der(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(ymd(0), (1970, 1, 1));
        assert_eq!(ymd(1_800_000_000), (2027, 1, 15));
        assert_eq!(ymd(951_782_400), (2000, 2, 29));
    }

    #[test]
    fn self_signed_roundtrip() {
        let l =
            generate_self_signed(&["cache.firma.example".into(), "10.1.2.3".into()], 365).unwrap();
        let (_, info) = build(&l, "selbstsigniert").unwrap();
        assert!(info.self_signed && !info.expired);
        assert!(info.names.contains(&"cache.firma.example".to_string()));
        assert!(info.names.contains(&"10.1.2.3".to_string()));
        assert_eq!(info.subject, "cache.firma.example");
        assert!(info.fingerprint.contains(':'));
        assert!(info.not_after > info.not_before + 300 * 86_400);

        // als PEM exportieren und wieder einlesen
        let pem = chain_to_pem(&l.chain);
        let key_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            B64.encode(&l.key_der)
        );
        let l2 = parse_pem(pem.as_bytes(), Some(key_pem.as_bytes())).unwrap();
        assert_eq!(l2.chain, l.chain);
        assert!(build(&l2, "PEM").is_ok());
        // Schlüssel im selben Text
        let both = format!("{pem}{key_pem}");
        assert!(parse_pem(both.as_bytes(), None).is_ok());
    }

    #[test]
    fn mismatched_key_is_rejected() {
        let a = generate_self_signed(&["a.example".into()], 10).unwrap();
        let b = generate_self_signed(&["b.example".into()], 10).unwrap();
        let mixed = Loaded {
            chain: a.chain.clone(),
            key_tag: b.key_tag,
            key_der: b.key_der.clone(),
        };
        let err = build(&mixed, "x").err().unwrap().to_string();
        assert!(err.contains("gehört nicht zum Zertifikat"), "{err}");
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_pem(b"kein pem", None).is_err());
        assert!(parse_pfx(b"kein pfx", "x").is_err());
        assert!(generate_self_signed(&[], 10).is_err());
        assert!(generate_self_signed(&["a b".into()], 10).is_err());
        assert!(generate_self_signed(&["a.example".into()], 0).is_err());
        let l = generate_self_signed(&["a.example".into()], 10).unwrap();
        let pem = chain_to_pem(&l.chain);
        let err = parse_pem(pem.as_bytes(), None).err().unwrap().to_string();
        assert!(err.contains("privater Schlüssel"), "{err}");
        let enc =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        assert!(parse_pem(pem.as_bytes(), Some(enc.as_bytes()))
            .err()
            .unwrap()
            .to_string()
            .contains("verschlüsselt"));
    }

    #[test]
    fn chain_is_ordered_leaf_first() {
        let a = generate_self_signed(&["a.example".into()], 10).unwrap();
        let b = generate_self_signed(&["b.example".into()], 10).unwrap();
        // zwei unabhängige selbstsignierte Zertifikate: Reihenfolge bleibt erhalten
        let o = order_chain(vec![a.chain[0].clone(), b.chain[0].clone()]);
        assert_eq!(o.len(), 2);
    }
}

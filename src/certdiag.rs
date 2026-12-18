//! Diagnose bei Zertifikatsfehlern: fragt den Server ohne Prüfung des Zertifikats ab und beschreibt die Kette,
//! die er tatsächlich sendet. So lässt sich unterscheiden, ob ein Stammzertifikat im Zertifikatsspeicher fehlt
//! (die Kette gehört zum echten Dienst) oder ob eine Firewall/ein Proxy das Zertifikat ersetzt (fremder Aussteller).
//! Es werden keine Daten gesendet; die Verbindung wird nach dem Handshake sofort geschlossen.

use anyhow::{anyhow, Context, Result};
use std::{sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _e: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &rustls::pki_types::CertificateDer<'_>,
        d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertSummary {
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
}

/// Kurzname: CN, sonst O, sonst der ganze Name.
fn short_name(dn: &x509_parser::x509::X509Name<'_>) -> String {
    for get in [dn.iter_common_name().next(), dn.iter_organization().next()]
        .into_iter()
        .flatten()
    {
        if let Ok(s) = get.as_str() {
            return s.to_string();
        }
    }
    dn.to_string()
}

pub fn summarize(der: &[u8]) -> Result<CertSummary> {
    let (_, c) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| anyhow!("Zertifikat nicht lesbar: {e}"))?;
    Ok(CertSummary {
        subject: short_name(c.subject()),
        issuer: short_name(c.issuer()),
        not_after: c.validity().not_after.to_string(),
    })
}

/// Handshake ohne Prüfung; liefert die vom Server gesendeten Zertifikate (Blatt zuerst).
#[allow(deprecated)]
fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Ergebnis der Abfrage: Adresse, mit der die Verbindung zustande kam, und die gesendeten Zertifikate.
pub struct Probe {
    pub peer: std::net::SocketAddr,
    pub chain: Vec<CertSummary>,
}

pub async fn probe_chain(host: &str, port: u16) -> Result<Probe> {
    let provider = ring_provider();
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .context("TLS-Versionen")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("ungültiger Servername"))?;
    let work = async {
        let tcp = TcpStream::connect((host, port)).await?;
        let peer = tcp.peer_addr()?;
        let tls = TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await?;
        let certs = tls
            .get_ref()
            .1
            .peer_certificates()
            .map(<[rustls::pki_types::CertificateDer<'_>]>::to_vec)
            .unwrap_or_default();
        Ok::<_, anyhow::Error>((peer, certs))
    };
    let (peer, certs) = tokio::time::timeout(Duration::from_secs(8), work)
        .await
        .map_err(|_| anyhow!("Zeitüberschreitung"))??;
    let chain = certs
        .iter()
        .map(|c| summarize(c.as_ref()))
        .collect::<Result<Vec<_>>>()?;
    Ok(Probe { peer, chain })
}

/// z. B. „api.github.com ← Sectigo … CA ← Wurzel: USERTrust ECC“
pub fn describe_chain(p: &Probe) -> String {
    let chain = &p.chain;
    let Some(last) = chain.last() else {
        return format!("Der Server {} hat kein Zertifikat gesendet", p.peer);
    };
    let mut parts: Vec<String> = chain.iter().map(|c| c.subject.clone()).collect();
    parts.push(format!("ausgestellt von: {}", last.issuer));
    format!(
        "Verbunden mit {}, gesendete Zertifikatskette: {} (Blattzertifikat gültig bis {})",
        p.peer,
        parts.join(" ← "),
        chain[0].not_after
    )
}

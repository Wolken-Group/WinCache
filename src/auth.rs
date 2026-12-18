//! Anmeldung am Web-Interface über das Active Directory (nach dem Vorbild von PrintStat).
//!
//! Der Browser sendet Benutzername und Kennwort an `/api/login`. Der Server meldet sich damit per LDAP am Domänencontroller an
//! (das prüft das Kennwort), liest Konto und Gruppen und legt eine Sitzung im Speicher an. Der Browser bekommt nur ein
//! zufälliges Token als Cookie (HttpOnly, SameSite=Strict, bei HTTPS Secure); der Server behält nur dessen SHA-256-Wert.
//! Kennwörter werden weder gespeichert noch protokolliert.
//!
//! Verbindungsart „signiert“ = LDAP auf Port 389 mit StartTLS (verschlüsselt), „ldaps“ = Port 636. Mit „Zertifikat des
//! Domänencontrollers prüfen“ prüft der Server dessen Zertifikat gegen den Zertifikatsspeicher des Rechners.
//!
//! Wer angemeldet ist, bestimmt das Verzeichnis, nicht die Eingabe: Nach der Suche des Kontos meldet sich der Server mit dem
//! gefundenen Eintrag (DN) und dem Kennwort noch einmal an. So kann eine Eingabe, die das Verzeichnis einem anderen Konto
//! zuordnet als die Suche (gleicher Name in einer vertrauten Domäne, doppelter Anmeldename), nie zur Sitzung eines fremden
//! Kontos führen.

use crate::settings::Settings;
use ldap3::{LdapConn, LdapConnSettings, LdapError, Scope, SearchEntry};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub const COOKIE_NAME: &str = "WCSitzung";
const LIMIT_USER: u32 = 5;
const LIMIT_IP: u32 = 20;
const WINDOW_MIN: u64 = 10;
const LOCK_MIN: u64 = 5;
/// Zeitlimit je Schritt am Domänencontroller. Ein Domänencontroller, der nicht antwortet, hält damit keinen Arbeitsfaden fest.
const LDAP_TIMEOUT: Duration = Duration::from_secs(20);
/// So viele Anmeldungen prüft der Server gleichzeitig am Domänencontroller. Weitere werden kurz abgewiesen.
const MAX_PARALLEL_LOGINS: usize = 4;
const MAX_SESSIONS: usize = 500;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Viewer,
    Admin,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }
}

#[derive(Clone, Default, Debug)]
pub struct AdGroup {
    pub name: String,
    pub sam: String,
    pub sid: String,
}

#[derive(Default, Debug)]
pub struct AdData {
    pub password_ok: bool,
    pub found: bool,
    pub active: bool,
    pub sam: String,
    pub upn: String,
    pub display: String,
    pub sid: String,
    pub netbios: String,
    pub groups: Vec<AdGroup>,
    pub group_error: String,
}

#[derive(Clone, Debug)]
pub struct Session {
    pub account: String,
    pub display: String,
    pub netbios: String,
    pub domain: String,
    pub group_sids: Vec<String>,
    pub group_count: usize,
    /// klein geschriebene Namen, SIDs und DOMÄNE\name von Konto und Gruppen
    pub keys: HashSet<String>,
    pub created: Instant,
    pub last: Instant,
}

#[derive(Default, Debug)]
pub struct LoginName {
    pub ok: bool,
    pub error: String,
    pub name: String,
    pub sam: String,
    pub upn: String,
}

struct Attempt {
    n: u32,
    since: Instant,
    until: Option<Instant>,
}

pub struct LoginError {
    pub status: u16,
    pub message: String,
}

impl LoginError {
    fn new(status: u16, m: impl Into<String>) -> Self {
        Self {
            status,
            message: m.into(),
        }
    }
}

pub struct LoginOk {
    pub token: String,
    pub account: String,
    pub display: String,
    pub role: Role,
}

pub struct Auth {
    sessions: Mutex<HashMap<String, Session>>,
    attempts: Mutex<HashMap<String, Attempt>>,
    running: AtomicUsize,
    netbios: Mutex<String>,
}

/// Belegt einen von wenigen Plätzen für gleichzeitige Anmeldungen am Domänencontroller; gibt ihn beim Verlassen frei.
struct Slot<'a>(&'a AtomicUsize);

impl<'a> Slot<'a> {
    fn take(a: &'a AtomicUsize) -> Option<Slot<'a>> {
        if a.fetch_add(1, SeqCst) >= MAX_PARALLEL_LOGINS {
            a.fetch_sub(1, SeqCst);
            return None;
        }
        Some(Slot(a))
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, SeqCst);
    }
}

// ---------------------------------------------------------------------------
// Namen, Domäne, LDAP
// ---------------------------------------------------------------------------

/// DNS-Name der Domäne: Einstellung, sonst die Domäne dieses Servers (Umgebung, sonst leer).
pub fn domain(s: &Settings) -> String {
    if !s.login_domain.is_empty() {
        return s.login_domain.clone();
    }
    for n in ["USERDNSDOMAIN", "DNSDOMAIN"] {
        if let Ok(d) = std::env::var(n) {
            if !d.is_empty() {
                return d.to_ascii_lowercase();
            }
        }
    }
    String::new()
}

/// Ziel der LDAP-Verbindung: der eingetragene Domänencontroller, sonst die Domäne.
pub fn target(s: &Settings) -> String {
    if !s.login_server.is_empty() {
        s.login_server.clone()
    } else {
        domain(s)
    }
}

fn ldap_filter_value(t: &str) -> String {
    t.replace('\\', "\\5c")
        .replace('*', "\\2a")
        .replace('(', "\\28")
        .replace(')', "\\29")
        .replace('\0', "\\00")
}

/// SID aus den Rohbytes (Revision, Anzahl, 48-Bit-Autorität, Unterautoritäten).
pub fn sid_text(raw: &[u8]) -> Option<String> {
    if raw.len() < 8 {
        return None;
    }
    let n = raw[1] as usize;
    if raw.len() < 8 + n * 4 {
        return None;
    }
    let mut auth: u64 = 0;
    for b in &raw[2..8] {
        auth = (auth << 8) | *b as u64;
    }
    let mut s = format!("S-{}-{}", raw[0], auth);
    for i in 0..n {
        let o = 8 + i * 4;
        s.push_str(&format!(
            "-{}",
            u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], raw[o + 3]])
        ));
    }
    Some(s)
}

fn ldap_error_text(e: &LdapError) -> String {
    match e {
        LdapError::LdapResult { result } => format!("LDAP-Fehler {} {}", result.rc, result.text),
        x => x.to_string(),
    }
}

fn ldap_code(e: &LdapError) -> Option<u32> {
    match e {
        LdapError::LdapResult { result } => Some(result.rc),
        _ => None,
    }
}

/// Verbindung zu einer LDAP-Adresse (ldap:// mit StartTLS oder ldaps://), mit oder ohne Prüfung des Zertifikats.
/// Aufbau samt TLS-Handshake hat ein festes Zeitlimit: Er läuft in einem eigenen Faden, auf den höchstens so lange
/// gewartet wird (die Bibliothek begrenzt nur den TCP-Verbindungsaufbau).
fn connect_url(url: &str, starttls: bool, verify: bool) -> Result<LdapConn, String> {
    let mut set = LdapConnSettings::new()
        .set_conn_timeout(LDAP_TIMEOUT)
        .set_no_tls_verify(!verify);
    if starttls {
        set = set.set_starttls(true);
    }
    let url = url.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    let th = std::thread::Builder::new()
        .name("ldap-connect".into())
        .spawn(move || {
            let _ = tx.send(LdapConn::with_settings(set, &url).map_err(|e| ldap_error_text(&e)));
        });
    if th.is_err() {
        return Err("Die Verbindung zum Domänencontroller konnte nicht gestartet werden.".into());
    }
    match rx.recv_timeout(LDAP_TIMEOUT + Duration::from_secs(5)) {
        Ok(r) => r,
        Err(_) => Err(
            "Zeitüberschreitung beim Verbindungsaufbau zum Domänencontroller (keine Antwort)."
                .into(),
        ),
    }
}

pub fn certificate_hint(error: &str, target: &str) -> Option<String> {
    let f = error.to_lowercase();
    if !f.contains("certificate") && !f.contains("zertifikat") {
        return None;
    }
    Some(
        if f.contains("unknownissuer") || f.contains("unknown issuer") {
            "Das Zertifikat des Domänencontrollers stammt von einer Zertifizierungsstelle, der dieser Rechner nicht vertraut. Das Stammzertifikat in den Zertifikatsspeicher des Rechners aufnehmen (Windows: Vertrauenswürdige Stammzertifizierungsstellen des Computers; Linux: Zertifikatsspeicher des Systems)."
            .to_string()
        } else if f.contains("notvalidforname") || f.contains("not valid for name") {
            format!("Das Zertifikat des Domänencontrollers ist nicht auf den Namen {target} ausgestellt. Unter „Domänencontroller“ den vollständigen Namen eintragen, der im Zertifikat steht (z. B. dc01.firma.example).")
        } else if f.contains("expired") {
            "Das Zertifikat des Domänencontrollers ist abgelaufen.".to_string()
        } else if f.contains("notvalidyet") || f.contains("not valid yet") {
            "Das Zertifikat des Domänencontrollers ist noch nicht gültig (Uhrzeit dieses Rechners prüfen).".to_string()
        } else {
            "Das Zertifikat des Domänencontrollers wurde nicht anerkannt.".to_string()
        },
    )
}

/// Verbindung zum Domänencontroller nach den Einstellungen. Ohne Bind (der folgt in den Aufrufern).
fn new_connection(s: &Settings, verify: bool) -> Result<LdapConn, String> {
    let z = target(s);
    if z.is_empty() {
        return Err("Es ist keine Domäne eingestellt (Einstellungen › Anmeldung).".into());
    }
    let ldaps = s.login_connection == "ldaps";
    // Die Ports lassen sich nur für Tests umstellen (Umgebungsvariablen), sonst gelten 389 und 636.
    let port = |var: &str, default: u16| {
        std::env::var(var)
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(default)
    };
    let url = if ldaps {
        format!("ldaps://{z}:{}", port("WINCACHE_LDAPS_PORT", 636))
    } else {
        format!("ldap://{z}:{}", port("WINCACHE_LDAP_PORT", 389))
    };
    connect_url(&url, !ldaps, verify).map_err(|t| match certificate_hint(&t, &z) {
        Some(h) => format!("{h} ({t})"),
        None => t,
    })
}

fn attr(e: &SearchEntry, name: &str) -> String {
    for (k, v) in &e.attrs {
        if k.eq_ignore_ascii_case(name) {
            return v.first().cloned().unwrap_or_default();
        }
    }
    String::new()
}

fn bin_attr(e: &SearchEntry, name: &str) -> Vec<Vec<u8>> {
    for (k, v) in &e.bin_attrs {
        if k.eq_ignore_ascii_case(name) {
            return v.clone();
        }
    }
    for (k, v) in &e.attrs {
        if k.eq_ignore_ascii_case(name) {
            return v.iter().map(|x| x.as_bytes().to_vec()).collect();
        }
    }
    Vec::new()
}

fn ad_search(
    con: &mut LdapConn,
    base: &str,
    filter: &str,
    scope: Scope,
    attrs: &[&str],
) -> Result<Vec<SearchEntry>, String> {
    let (rs, _res) = con
        .with_timeout(LDAP_TIMEOUT)
        .search(base, scope, filter, attrs.to_vec())
        .map_err(|e| ldap_error_text(&e))?
        .success()
        .map_err(|e| ldap_error_text(&e))?;
    // Nur echte Einträge: Verweise auf andere Verzeichnisbereiche zählen nicht als Treffer
    Ok(rs
        .into_iter()
        .filter(|e| !e.is_ref() && !e.is_intermediate())
        .map(SearchEntry::construct)
        .collect())
}

/// Grunddaten des Verzeichnisses (RootDSE): defaultNamingContext, configurationNamingContext, dnsHostName.
fn ad_basics(con: &mut LdapConn) -> Result<[String; 3], String> {
    let e = ad_search(
        con,
        "",
        "(objectClass=*)",
        Scope::Base,
        &[
            "defaultNamingContext",
            "configurationNamingContext",
            "dnsHostName",
        ],
    )?;
    let e = e
        .first()
        .ok_or("Der Domänencontroller liefert keine Grunddaten (RootDSE).")?;
    Ok([
        attr(e, "defaultNamingContext"),
        attr(e, "configurationNamingContext"),
        attr(e, "dnsHostName"),
    ])
}

impl Auth {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(HashMap::new()),
            attempts: Mutex::new(HashMap::new()),
            running: AtomicUsize::new(0),
            netbios: Mutex::new(String::new()),
        })
    }

    fn domain_names(&self, s: &Settings) -> Vec<String> {
        let mut l = Vec::new();
        let dns = domain(s);
        if !dns.is_empty() {
            l.push(dns.clone());
            if let Some(p) = dns.find('.') {
                if p > 0 {
                    l.push(dns[..p].to_string());
                }
            }
        }
        if s.login_domain.is_empty() {
            if let Ok(ud) = std::env::var("USERDOMAIN") {
                if !ud.is_empty() {
                    l.push(ud);
                }
            }
        }
        let nb = self.netbios.lock().unwrap().clone();
        if !nb.is_empty() {
            l.push(nb);
        }
        l
    }

    /// Benutzername: „name“, „DOMÄNE\name“ oder „name@domäne“ (UPN). Die Domäne muss die eingestellte sein.
    pub fn split_name(&self, input: &str, s: &Settings) -> LoginName {
        let mut r = LoginName::default();
        let t = input.trim();
        let n = t.chars().count();
        let bad = |r: &mut LoginName, m: &str| {
            r.error = m.into();
        };
        if n < 1 {
            bad(&mut r, "Bitte den Benutzernamen eingeben.");
            return r;
        }
        if n > 256 || t.chars().any(|c| c.is_control()) {
            bad(&mut r, "Der Benutzername ist ungültig.");
            return r;
        }
        let sam_ok = |x: &str| {
            let c = x.chars().count();
            (1..=64).contains(&c)
                && !x
                    .chars()
                    .any(|c| c.is_control() || "\"/\\[]:;|=,+*?<>@".contains(c))
        };
        if let Some(bs) = t.find('\\') {
            let dom = &t[..bs];
            let sam = &t[bs + 1..];
            if !self
                .domain_names(s)
                .iter()
                .any(|d| d.eq_ignore_ascii_case(dom))
            {
                r.error = format!("Die Domäne „{dom}“ ist hier nicht zugelassen.");
                return r;
            }
            if !sam_ok(sam) {
                bad(&mut r, "Der Benutzername ist ungültig.");
                return r;
            }
            r.sam = sam.into();
            r.name = sam.into();
            r.ok = true;
            return r;
        }
        if let Some(at) = t.find('@') {
            if at > 0 {
                let (local, dom) = (&t[..at], &t[at + 1..]);
                let dom_ok = !dom.is_empty()
                    && dom.len() <= 255
                    && !dom.starts_with(['.', '-'])
                    && !dom.ends_with(['.', '-'])
                    && dom
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
                if !sam_ok(local) || local.contains(char::is_whitespace) || !dom_ok {
                    bad(&mut r, "Der Benutzername ist ungültig.");
                    return r;
                }
                r.upn = t.into();
                r.sam = local.into();
                r.name = t.into();
                r.ok = true;
                return r;
            }
        }
        if !sam_ok(t) {
            bad(&mut r, "Der Benutzername ist ungültig.");
            return r;
        }
        r.sam = t.into();
        r.name = t.into();
        r.ok = true;
        r
    }

    /// Anmeldung des Benutzers am Verzeichnis und Lesen von Konto und Gruppen (blockierend).
    /// `password_ok == false`: Name oder Kennwort stimmt nicht (oder Konto gesperrt, deaktiviert, abgelaufen).
    /// Andere Fehler (Controller nicht erreichbar) kommen als Err.
    fn ad_login(&self, name: &LoginName, password: &str, s: &Settings) -> Result<AdData, String> {
        let mut d = AdData {
            active: true,
            ..Default::default()
        };
        if password.is_empty() {
            return Ok(d);
        }
        let dom = domain(s);
        let who = if !name.upn.is_empty() {
            name.upn.clone()
        } else {
            if dom.is_empty() {
                return Err("Für die Anmeldung muss die Domäne eingestellt sein (Einstellungen › Anmeldung).".into());
            }
            format!("{}@{}", name.sam, dom)
        };
        let mut con = new_connection(s, s.login_verify_cert)?;
        match con.with_timeout(LDAP_TIMEOUT).simple_bind(&who, password) {
            Ok(r) => {
                if r.rc == 49 {
                    return Ok(d);
                }
                r.success().map_err(|e| ldap_error_text(&e))?;
            }
            Err(e) => {
                if ldap_code(&e) == Some(49) {
                    return Ok(d);
                }
                return Err(ldap_error_text(&e));
            }
        }
        d.password_ok = true;

        let g = ad_basics(&mut con)?;
        let base = g[0].clone();
        if base.is_empty() {
            return Err(
                "Der Domänencontroller nennt keinen Standardbereich (defaultNamingContext).".into(),
            );
        }
        let attrs = [
            "sAMAccountName",
            "userPrincipalName",
            "displayName",
            "cn",
            "objectSid",
            "userAccountControl",
        ];
        let by_upn = |v: &str| {
            format!(
                "(&(objectCategory=person)(objectClass=user)(userPrincipalName={}))",
                ldap_filter_value(v)
            )
        };
        let by_sam = |v: &str| {
            format!(
                "(&(objectCategory=person)(objectClass=user)(sAMAccountName={}))",
                ldap_filter_value(v)
            )
        };
        let mut hits = if !name.upn.is_empty() {
            ad_search(&mut con, &base, &by_upn(&name.upn), Scope::Subtree, &attrs)?
        } else {
            ad_search(&mut con, &base, &by_sam(&name.sam), Scope::Subtree, &attrs)?
        };
        if hits.is_empty() && !name.upn.is_empty() {
            hits = ad_search(&mut con, &base, &by_sam(&name.sam), Scope::Subtree, &attrs)?;
        }
        // Mehrere Treffer (doppelter Anmeldename): keine Anmeldung, statt eines der Konten zu wählen
        if hits.len() > 1 {
            tracing::warn!(
                "Anmeldung: Der Name {} ist im Verzeichnis nicht eindeutig ({} Konten). Die Anmeldung wird abgelehnt.",
                name.name,
                hits.len()
            );
            let _ = con.unbind();
            return Ok(d);
        }
        let u = match hits.first() {
            Some(u) if !u.dn.is_empty() => u,
            _ => {
                let _ = con.unbind();
                return Ok(d);
            }
        };
        // Das Kennwort muss zu genau diesem Konto gehören: mit dem gefundenen Eintrag noch einmal anmelden.
        let confirmed = match con.with_timeout(LDAP_TIMEOUT).simple_bind(&u.dn, password) {
            Ok(r) if r.rc == 0 => true,
            Ok(r) if r.rc == 49 => false,
            Ok(r) => {
                r.success().map_err(|e| ldap_error_text(&e))?;
                false
            }
            Err(e) if ldap_code(&e) == Some(49) => false,
            Err(e) => return Err(ldap_error_text(&e)),
        };
        if !confirmed {
            tracing::warn!(
                "Anmeldung: Das Verzeichnis ordnet die Eingabe {} einem anderen Konto zu als die Suche ({}). Die Anmeldung wird abgelehnt.",
                name.name,
                u.dn
            );
            d.password_ok = false;
            return Ok(d);
        }
        d.found = true;
        d.sam = attr(u, "sAMAccountName");
        d.upn = attr(u, "userPrincipalName");
        d.display = attr(u, "displayName");
        if d.display.is_empty() {
            d.display = attr(u, "cn");
        }
        d.sid = bin_attr(u, "objectSid")
            .first()
            .and_then(|b| sid_text(b))
            .unwrap_or_default();
        let uac: i64 = attr(u, "userAccountControl").parse().unwrap_or(0);
        if uac & 2 != 0 {
            d.active = false;
        }

        // NetBIOS-Name der Domäne (für die Schreibweise DOMÄNE\name)
        if !g[1].is_empty() {
            let f = format!(
                "(&(objectClass=crossRef)(nCName={}))",
                ldap_filter_value(&base)
            );
            if let Ok(x) = ad_search(
                &mut con,
                &format!("CN=Partitions,{}", g[1]),
                &f,
                Scope::OneLevel,
                &["nETBIOSName"],
            ) {
                if let Some(e) = x.first() {
                    d.netbios = attr(e, "nETBIOSName");
                }
            }
        }
        if d.netbios.is_empty() && !dom.is_empty() {
            d.netbios = dom.split('.').next().unwrap_or(&dom).to_uppercase();
        }
        if !d.netbios.is_empty() {
            *self.netbios.lock().unwrap() = d.netbios.clone();
        }

        // Gruppen: tokenGroups enthält die Kennungen aller Sicherheitsgruppen, auch verschachtelte und die primäre Gruppe
        let udn = u.dn.clone();
        let res: Result<(), String> = (|| {
            let t = ad_search(
                &mut con,
                &udn,
                "(objectClass=*)",
                Scope::Base,
                &["tokenGroups"],
            )?;
            let mut sids: Vec<String> = Vec::new();
            if let Some(e) = t.first() {
                for b in bin_attr(e, "tokenGroups") {
                    if let Some(s) = sid_text(&b) {
                        sids.push(s);
                    }
                }
            }
            let mut names: HashMap<String, AdGroup> = HashMap::new();
            for part in sids.chunks(40) {
                let f = format!(
                    "(|{})",
                    part.iter()
                        .map(|s| format!("(objectSid={s})"))
                        .collect::<String>()
                );
                match ad_search(
                    &mut con,
                    &base,
                    &f,
                    Scope::Subtree,
                    &["sAMAccountName", "cn", "objectSid"],
                ) {
                    Ok(l) => {
                        for ge in l {
                            if let Some(gs) =
                                bin_attr(&ge, "objectSid").first().and_then(|b| sid_text(b))
                            {
                                names.insert(
                                    gs.to_lowercase(),
                                    AdGroup {
                                        name: attr(&ge, "cn"),
                                        sam: attr(&ge, "sAMAccountName"),
                                        sid: String::new(),
                                    },
                                );
                            }
                        }
                    }
                    Err(e) => {
                        if d.group_error.is_empty() {
                            d.group_error =
                                format!("Die Namen der Gruppen konnten nicht gelesen werden: {e}");
                        }
                    }
                }
            }
            for s in sids {
                let mut gr = AdGroup {
                    sid: s.clone(),
                    ..Default::default()
                };
                if let Some(n) = names.get(&s.to_lowercase()) {
                    gr.name = n.name.clone();
                    gr.sam = n.sam.clone();
                }
                d.groups.push(gr);
            }
            Ok(())
        })();
        if let Err(e) = res {
            d.group_error = e;
        }
        let _ = con.unbind();
        Ok(d)
    }

    // ----- Sperre bei Fehlversuchen ----------------------------------------------------

    fn locked_for(&self, user: &str, ip: &str) -> u64 {
        let now = Instant::now();
        let m = self.attempts.lock().unwrap();
        let mut rest = 0;
        for key in [format!("u:{}", user.to_lowercase()), format!("i:{ip}")] {
            if let Some(until) = m.get(&key).and_then(|e| e.until) {
                if until > now {
                    rest = rest.max((until - now).as_secs_f64().ceil() as u64);
                }
            }
        }
        rest
    }

    fn failed_attempt(&self, user: &str, ip: &str) {
        let now = Instant::now();
        let mut m = self.attempts.lock().unwrap();
        if m.len() > 2000 {
            m.retain(|_, v| {
                now.duration_since(v.since).as_secs() <= WINDOW_MIN * 60
                    || v.until.map(|b| b >= now).unwrap_or(false)
            });
        }
        if m.len() > 20_000 {
            m.retain(|_, v| v.until.map(|b| b >= now).unwrap_or(false));
        }
        if m.len() > 40_000 {
            m.clear();
        }
        let keys = [format!("u:{}", user.to_lowercase()), format!("i:{ip}")];
        let limits = [LIMIT_USER, LIMIT_IP];
        for i in 0..2 {
            let e = m.entry(keys[i].clone()).or_insert(Attempt {
                n: 0,
                since: now,
                until: None,
            });
            if now.duration_since(e.since).as_secs() > WINDOW_MIN * 60 {
                *e = Attempt {
                    n: 0,
                    since: now,
                    until: None,
                };
            }
            e.n += 1;
            if e.n >= limits[i] {
                e.until = Some(now + Duration::from_secs(LOCK_MIN * 60));
                e.n = 0;
                e.since = now;
            }
        }
    }

    fn clear_attempts(&self, user: &str) {
        self.attempts
            .lock()
            .unwrap()
            .remove(&format!("u:{}", user.to_lowercase()));
    }

    // ----- Anmelden, Sitzungen -------------------------------------------------------------

    pub async fn login(
        self: &Arc<Self>,
        s: &Settings,
        ip: &str,
        input: &str,
        password: &str,
        extra_admins: &[String],
    ) -> Result<LoginOk, LoginError> {
        let input: String = input
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect();
        if input.trim().is_empty() || password.is_empty() {
            return Err(LoginError::new(
                400,
                "Bitte Benutzername und Kennwort eingeben.",
            ));
        }
        if input.chars().count() > 256 || password.chars().count() > 256 {
            return Err(LoginError::new(
                400,
                "Benutzername oder Kennwort ist zu lang.",
            ));
        }
        let p = self.split_name(&input, s);
        // Fehlversuche zählen je Konto, egal ob name, DOMÄNE\name oder name@domäne eingegeben wurde
        let key = if p.ok { p.sam.clone() } else { input.clone() };

        let wait = self.locked_for(&key, ip);
        if wait > 0 {
            tracing::warn!(target: "wincache::audit", "Anmeldung von {input} ({ip}) abgewiesen: zu viele Fehlversuche, gesperrt für {wait} s.");
            let min = (wait as f64 / 60.0).ceil() as u64;
            return Err(LoginError::new(
                429,
                format!("Zu viele Fehlversuche. Bitte in {min} Minute(n) erneut versuchen."),
            ));
        }
        if !p.ok {
            self.failed_attempt(&key, ip);
            tracing::warn!(target: "wincache::audit", "Anmeldung von {input} ({ip}) abgewiesen: {}", p.error);
            return Err(LoginError::new(401, p.error));
        }
        let slot = Slot::take(&self.running).ok_or_else(|| {
            LoginError::new(503, "Zurzeit laufen sehr viele Anmeldungen. Bitte in einigen Sekunden erneut versuchen.")
        })?;
        let me = self.clone();
        let (s2, p2, pw) = (s.clone(), p, password.to_string());
        let d = tokio::task::spawn_blocking(move || me.ad_login(&p2, &pw, &s2))
            .await
            .map_err(|_| LoginError::new(500, "Interner Fehler bei der Anmeldung."))?;
        drop(slot);
        let wrong = || LoginError::new(401, "Benutzername oder Kennwort ist falsch.");
        let d = match d {
            Ok(d) => d,
            Err(ex) => {
                tracing::error!(target: "wincache::audit", "Anmeldung von {input}: Das Active Directory konnte nicht abgefragt werden: {ex} [Ziel {}, {}]", target(s), s.login_connection);
                return Err(LoginError::new(
                    503,
                    "Das Active Directory konnte nicht abgefragt werden. Einzelheiten stehen im Ereignisprotokoll (Einstellungen › Anmeldung prüft die Verbindung).",
                ));
            }
        };
        if !d.password_ok {
            self.failed_attempt(&key, ip);
            tracing::warn!(target: "wincache::audit", "Anmeldung von {input} ({ip}) fehlgeschlagen: Benutzername oder Kennwort falsch (oder Konto gesperrt, deaktiviert, abgelaufen).");
            tokio::time::sleep(Duration::from_millis(400)).await;
            return Err(wrong());
        }
        if !d.found || !d.active {
            self.failed_attempt(&key, ip);
            tracing::warn!(target: "wincache::audit", "Anmeldung von {input} ({ip}) abgewiesen: Das Konto wurde in der Domäne nicht gefunden oder ist deaktiviert.");
            tokio::time::sleep(Duration::from_millis(400)).await;
            return Err(wrong());
        }
        if !d.group_error.is_empty() {
            tracing::warn!(target: "wincache::audit", "Anmeldung von {input}: Die Gruppen konnten nicht vollständig gelesen werden: {}", d.group_error);
        }
        let sess = to_session(&d, &domain(s));
        let Some(role) = role_of(&sess, s, extra_admins) else {
            tracing::warn!(target: "wincache::audit", "Anmeldung von {} ({ip}) abgewiesen: Das Konto ist weder Administrator noch Mitglied einer Gruppe mit Leserechten.", sess.account);
            return Err(LoginError::new(
                403,
                "Dieses Konto hat keinen Zugriff auf WinCache. Den Zugriff legt ein Administrator unter Einstellungen › Anmeldung fest.",
            ));
        };
        let (account, display, groups) =
            (sess.account.clone(), sess.display.clone(), sess.group_count);
        let token = self.register(sess, s);
        self.clear_attempts(&key);
        tracing::info!(target: "wincache::audit", "Angemeldet: {account} von {ip} ({groups} Gruppen, {})", if role == Role::Admin { "Administrator" } else { "lesend" });
        Ok(LoginOk {
            token,
            account,
            display,
            role,
        })
    }

    fn register(&self, sess: Session, s: &Settings) -> String {
        let token = crate::crypto::random_token().unwrap_or_default();
        let mut m = self.sessions.lock().unwrap();
        let now = Instant::now();
        let idle = u64::from(s.login_idle_minutes) * 60;
        let max = u64::from(s.login_max_hours) * 3600;
        m.retain(|_, x| {
            now.duration_since(x.last).as_secs() <= idle
                && now.duration_since(x.created).as_secs() <= max
        });
        if m.len() > MAX_SESSIONS {
            let mut all: Vec<(String, Instant)> =
                m.iter().map(|(k, v)| (k.clone(), v.last)).collect();
            all.sort_by_key(|x| x.1);
            let n = m.len() - (MAX_SESSIONS - 50);
            for (k, _) in all.into_iter().take(n) {
                m.remove(&k);
            }
        }
        m.insert(token_hash(&token), sess);
        token
    }

    /// Sitzung zum Cookie-Token. `touch`: false bei automatischen Aktualisierungen (halten die Sitzung nicht am Leben).
    pub fn session(&self, token: &str, s: &Settings, touch: bool) -> Option<Session> {
        if token.is_empty() {
            return None;
        }
        let h = token_hash(token);
        let mut m = self.sessions.lock().unwrap();
        let now = Instant::now();
        let x = m.get_mut(&h)?;
        let idle = u64::from(s.login_idle_minutes) * 60;
        let max = u64::from(s.login_max_hours) * 3600;
        if now.duration_since(x.last).as_secs() > idle
            || now.duration_since(x.created).as_secs() > max
        {
            m.remove(&h);
            return None;
        }
        if touch {
            x.last = now;
        }
        Some(x.clone())
    }

    pub fn logout(&self, token: &str) -> Option<String> {
        if token.is_empty() {
            return None;
        }
        self.sessions
            .lock()
            .unwrap()
            .remove(&token_hash(token))
            .map(|s| s.account)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    /// Erreicht der Server einen Domänencontroller (ohne Anmeldung)? Das Zertifikat wird dabei immer beurteilt.
    pub fn test_connection(&self, s: &Settings) -> Value {
        let mut r = json!({
            "ok": false, "message": "", "domain": domain(s), "controller": "",
            "cert_checked": s.login_verify_cert, "cert_ok": Value::Null, "cert_message": ""
        });
        if domain(s).is_empty() && s.login_server.is_empty() {
            r["message"] = "Es ist keine Domäne eingestellt.".into();
            return r;
        }
        let res: Result<[String; 3], String> = (|| {
            let mut con = new_connection(s, s.login_verify_cert)?;
            let g = ad_basics(&mut con)?;
            let _ = con.unbind();
            Ok(g)
        })();
        match res {
            Ok(g) => {
                let kind = if s.login_connection == "ldaps" {
                    "LDAPS, Port 636"
                } else {
                    "LDAP, Port 389, verschlüsselt mit StartTLS"
                };
                r["ok"] = true.into();
                r["controller"] = g[2].clone().into();
                r["message"] = format!(
                    "Der Domänencontroller {} ist erreichbar ({kind}, Verzeichnis {}). Konto und Gruppen werden bei jeder Anmeldung mit den Zugangsdaten des Benutzers gelesen.",
                    g[2], g[0]
                )
                .into();
            }
            Err(e) => r["message"] = format!("Die Verbindung ist fehlgeschlagen: {e}").into(),
        }
        // Zertifikat unabhängig von der Einstellung beurteilen
        match new_connection(s, true) {
            Ok(mut con) => {
                let _ = con.unbind();
                r["cert_ok"] = true.into();
            }
            Err(e) => {
                if certificate_hint(&e, &target(s)).is_some() {
                    r["cert_ok"] = false.into();
                    r["cert_message"] = e.into();
                }
            }
        }
        r
    }
}

fn token_hash(t: &str) -> String {
    Sha256::digest(t.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn keys_of(d: &AdData) -> HashSet<String> {
    let mut set = HashSet::new();
    let nb = &d.netbios;
    for n in [&d.sam, &d.upn, &d.sid] {
        if !n.is_empty() {
            set.insert(n.to_lowercase());
        }
    }
    if !d.sam.is_empty() && !nb.is_empty() {
        set.insert(format!("{nb}\\{}", d.sam).to_lowercase());
    }
    for g in &d.groups {
        for n in [&g.name, &g.sam, &g.sid] {
            if !n.is_empty() {
                set.insert(n.to_lowercase());
            }
        }
        if !nb.is_empty() {
            for n in [&g.name, &g.sam] {
                if !n.is_empty() {
                    set.insert(format!("{nb}\\{n}").to_lowercase());
                }
            }
        }
    }
    set
}

fn to_session(d: &AdData, domain: &str) -> Session {
    let mut account = d.sam.clone();
    if !d.netbios.is_empty() && !d.sam.is_empty() {
        account = format!("{}\\{}", d.netbios, d.sam);
    }
    let display = if d.display.is_empty() {
        account.clone()
    } else {
        d.display.clone()
    };
    let now = Instant::now();
    Session {
        account,
        display,
        netbios: d.netbios.clone(),
        domain: domain.to_string(),
        group_sids: d
            .groups
            .iter()
            .filter(|g| !g.sid.is_empty())
            .map(|g| g.sid.clone())
            .collect(),
        group_count: d.groups.len(),
        keys: keys_of(d),
        created: now,
        last: now,
    }
}

/// Steht ein Eintrag der Liste (Konto oder Gruppe) für diesen Benutzer? Erlaubt sind name, DOMÄNE\name, UPN und SID.
pub fn matches_entry(s: &Session, entry: &str) -> bool {
    let e = entry.trim();
    if e.is_empty() {
        return false;
    }
    if s.keys.contains(&e.to_lowercase()) {
        return true;
    }
    if let Some(p) = e.find('\\') {
        if p > 0 {
            let (dom, rest) = (&e[..p], &e[p + 1..]);
            let mut own = vec![s.netbios.clone(), s.domain.clone()];
            if let Some(pu) = s.domain.find('.') {
                if pu > 0 {
                    own.push(s.domain[..pu].to_string());
                }
            }
            if own.iter().any(|x| x.eq_ignore_ascii_case(dom))
                && s.keys.contains(&rest.to_lowercase())
            {
                return true;
            }
        }
    }
    false
}

fn is_domain_admin_sid(sid: &str) -> bool {
    sid == "S-1-5-32-544"
        || (sid.starts_with("S-1-5-21-") && (sid.ends_with("-512") || sid.ends_with("-519")))
}

/// Rolle laut Einstellungen. Administrator: Konto oder Gruppe aus der Liste; ist die Liste leer, gelten Domänen- und
/// Organisations-Administratoren. Lesend: Mitglieder der Gruppen unter „Lesende Gruppen“. Sonst kein Zugriff.
pub fn role_of(sess: &Session, s: &Settings, extra_admins: &[String]) -> Option<Role> {
    if extra_admins.iter().any(|e| matches_entry(sess, e)) {
        return Some(Role::Admin);
    }
    let admin = if s.login_admins.is_empty() {
        sess.group_sids.iter().any(|g| is_domain_admin_sid(g))
    } else {
        s.login_admins.iter().any(|e| matches_entry(sess, e))
    };
    if admin {
        return Some(Role::Admin);
    }
    if s.login_viewers.iter().any(|e| matches_entry(sess, e)) {
        return Some(Role::Viewer);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            login_domain: "firma.example".into(),
            ..Settings::default()
        }
    }

    fn data() -> AdData {
        AdData {
            password_ok: true,
            found: true,
            active: true,
            sam: "anna".into(),
            upn: "anna@firma.example".into(),
            display: "Anna Admin".into(),
            sid: "S-1-5-21-1-2-3-1105".into(),
            netbios: "FIRMA".into(),
            groups: vec![
                AdGroup {
                    name: "Domänen-Admins".into(),
                    sam: "Domänen-Admins".into(),
                    sid: "S-1-5-21-1-2-3-512".into(),
                },
                AdGroup {
                    name: "WinCache-Leser".into(),
                    sam: "WinCache-Leser".into(),
                    sid: "S-1-5-21-1-2-3-2001".into(),
                },
            ],
            ..Default::default()
        }
    }

    #[test]
    fn sid_parsing() {
        let raw = [
            1u8, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0, 2, 0, 0,
        ];
        assert_eq!(sid_text(&raw).unwrap(), "S-1-5-21-1-2-3-512");
        assert!(sid_text(&raw[..6]).is_none());
        assert!(sid_text(&raw[..12]).is_none());
    }

    #[test]
    fn login_slots_are_released() {
        let n = AtomicUsize::new(0);
        let held: Vec<_> = (0..MAX_PARALLEL_LOGINS)
            .map(|_| Slot::take(&n).unwrap())
            .collect();
        assert!(Slot::take(&n).is_none());
        drop(held);
        assert_eq!(n.load(SeqCst), 0);
        assert!(Slot::take(&n).is_some());
        assert_eq!(
            n.load(SeqCst),
            0,
            "ein sofort verworfener Platz muss wieder frei sein"
        );
    }

    #[test]
    fn name_input() {
        let a = Auth::new();
        let s = settings();
        let n = a.split_name("anna", &s);
        assert!(n.ok && n.sam == "anna" && n.upn.is_empty());
        let n = a.split_name("FIRMA\\anna", &s);
        assert!(
            n.ok && n.sam == "anna",
            "NetBIOS-Name = erster Teil der Domäne: {}",
            n.error
        );
        let n = a.split_name("firma.example\\anna", &s);
        assert!(n.ok);
        let n = a.split_name("anna@firma.example", &s);
        assert!(n.ok && n.upn == "anna@firma.example" && n.sam == "anna");
        assert!(!a.split_name("ANDERE\\anna", &s).ok);
        assert!(!a.split_name("", &s).ok);
        assert!(!a.split_name("a*b", &s).ok);
        assert!(!a.split_name("a,b", &s).ok);
        assert!(!a.split_name("a@", &s).ok);
        assert!(!a.split_name("x\u{1}y", &s).ok);
        assert!(!a.split_name(&"x".repeat(300), &s).ok);
    }

    #[test]
    fn roles() {
        let s = settings();
        let sess = to_session(&data(), "firma.example");
        assert_eq!(sess.account, "FIRMA\\anna");
        assert_eq!(
            role_of(&sess, &s, &[]),
            Some(Role::Admin),
            "leere Liste: Domänen-Admins"
        );

        let mut s2 = s.clone();
        s2.login_admins = vec!["FIRMA\\Bernd".into()];
        assert_eq!(
            role_of(&sess, &s2, &[]),
            None,
            "Liste gesetzt: Domänen-Admins reichen nicht mehr"
        );
        s2.login_viewers = vec!["WinCache-Leser".into()];
        assert_eq!(role_of(&sess, &s2, &[]), Some(Role::Viewer));
        s2.login_admins = vec!["FIRMA\\anna".into()];
        assert_eq!(role_of(&sess, &s2, &[]), Some(Role::Admin));
        s2.login_admins = vec!["S-1-5-21-1-2-3-2001".into()];
        assert_eq!(
            role_of(&sess, &s2, &[]),
            Some(Role::Admin),
            "Gruppe per SID"
        );
        s2.login_admins = vec![];
        s2.login_viewers = vec![];
        let mut d = data();
        d.groups.remove(0);
        let sess2 = to_session(&d, "firma.example");
        assert_eq!(role_of(&sess2, &s2, &[]), None);
        assert_eq!(
            role_of(&sess2, &s2, &["anna@firma.example".to_string()]),
            Some(Role::Admin)
        );
    }

    #[test]
    fn sessions_expire_and_throttle() {
        let a = Auth::new();
        let s = settings();
        let tok = a.register(to_session(&data(), "firma.example"), &s);
        assert!(a.session(&tok, &s, true).is_some());
        assert!(a.session("falsch", &s, true).is_none());
        assert_eq!(a.logout(&tok).as_deref(), Some("FIRMA\\anna"));
        assert!(a.session(&tok, &s, true).is_none());

        for _ in 0..LIMIT_USER {
            assert_eq!(a.locked_for("anna", "10.0.0.9"), 0);
            a.failed_attempt("anna", "10.0.0.9");
        }
        assert!(
            a.locked_for("ANNA", "10.0.0.8") > 0,
            "Sperre gilt je Konto, unabhängig von Groß-/Kleinschreibung"
        );
        assert_eq!(a.locked_for("bernd", "10.0.0.8"), 0);
        a.clear_attempts("anna");
        for _ in 0..LIMIT_IP {
            a.failed_attempt(&format!("u{}", rand_suffix()), "10.0.0.7");
        }
        assert!(
            a.locked_for("irgendwer", "10.0.0.7") > 0,
            "Sperre je Adresse"
        );
    }

    fn rand_suffix() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        N.fetch_add(1, Ordering::SeqCst)
    }
}

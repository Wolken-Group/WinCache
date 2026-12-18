//! Netzwerk: öffnet und überwacht die Listener (Cache-Port, optional Cache über HTTPS, Web-Interface).
//!
//! Die Adressen stehen in der Datenbank. Wird im Web-Interface etwas geändert, probiert der Verwalter den neuen Port
//! zuerst aus und gibt den alten erst danach frei; schlägt das Öffnen fehl, bleibt der alte erhalten.
//! Für viele gleichzeitige Clients: großer Listen-Backlog, TCP-Keepalive, Obergrenze für Verbindungen, Zeitlimit
//! für das Senden der Anfragezeilen.

use crate::{admin, proxy::App, settings::Snapshot};
use hyper::{server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Serialize;
use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{atomic::Ordering::Relaxed, Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_util::sync::CancellationToken;

const BACKLOG: i32 = 4096;
const ADMIN_MAX_CONNS: usize = 256;
const RETRY_SECS: u64 = 15;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Cache,
    CacheTls,
    Admin { https: bool },
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Spec {
    addr: SocketAddr,
    mode: Mode,
}

struct Running {
    spec: Spec,
    cancel: CancellationToken,
}

#[derive(Serialize, Clone, Default, Debug)]
pub struct SlotStatus {
    pub wanted: Option<String>,
    pub active: Option<String>,
    pub https: bool,
    pub error: Option<String>,
}

pub type Status = Mutex<HashMap<&'static str, SlotStatus>>;

const SLOTS: [&str; 3] = ["cache", "cache_tls", "admin"];

/// Öffnet einen Port mit großem Backlog. Unter Windows ohne SO_REUSEADDR (sonst könnte ein anderes Programm denselben
/// Port mitbenutzen).
pub fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(false);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(BACKLOG)?;
    TcpListener::from_std(sock.into())
}

fn tune(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(20));
    let _ = SockRef::from(stream).set_tcp_keepalive(&ka);
}

fn desired(app: &App, snap: &Snapshot) -> HashMap<&'static str, Option<Spec>> {
    let mut m = HashMap::new();
    let parse = |t: &str| t.trim().parse::<SocketAddr>().ok();
    m.insert(
        "cache",
        parse(&snap.s.cache_listen).map(|addr| Spec {
            addr,
            mode: Mode::Cache,
        }),
    );
    m.insert(
        "cache_tls",
        if app.tls.has_cert() && !app.boot.no_https {
            parse(&snap.s.cache_tls_listen).map(|addr| Spec {
                addr,
                mode: Mode::CacheTls,
            })
        } else {
            None
        },
    );
    let https = snap.s.admin_https && !app.boot.no_https && app.tls.has_cert();
    m.insert(
        "admin",
        app.boot
            .admin_listen
            .or_else(|| parse(&snap.s.admin_listen))
            .map(|addr| Spec {
                addr,
                mode: Mode::Admin { https },
            }),
    );
    m
}

fn start(app: &Arc<App>, spec: &Spec) -> io::Result<Running> {
    let listener = bind(spec.addr)?;
    let cancel = CancellationToken::new();
    tokio::spawn(accept_loop(
        app.clone(),
        listener,
        spec.mode,
        cancel.clone(),
    ));
    Ok(Running {
        spec: spec.clone(),
        cancel,
    })
}

fn describe(spec: &Spec) -> String {
    let proto = match spec.mode {
        Mode::Cache | Mode::Admin { https: false } => "http",
        _ => "https",
    };
    format!("{proto}://{}", spec.addr)
}

/// Hält die Listener passend zu den Einstellungen. Läuft, bis das Programm beendet wird.
pub async fn supervise(app: Arc<App>) {
    let mut rx = app.hub.subscribe();
    let mut running: HashMap<&'static str, Running> = HashMap::new();
    loop {
        let snap = app.hub.get();
        app.apply_limits(&snap);
        let want = desired(&app, &snap);
        let mut retry = false;
        for slot in SLOTS {
            let want = want.get(slot).cloned().flatten();
            let mut st = SlotStatus {
                wanted: want.as_ref().map(describe),
                ..Default::default()
            };
            match (&want, running.get(slot)) {
                (None, Some(r)) => {
                    r.cancel.cancel();
                    tracing::info!("Port {} ({slot}) wurde geschlossen", r.spec.addr);
                    running.remove(slot);
                }
                (Some(w), Some(r)) if *w == r.spec => {}
                (Some(w), cur) => {
                    // gleiche Adresse (z. B. HTTP→HTTPS): erst freigeben, dann neu öffnen
                    let same_addr = cur.is_some_and(|r| r.spec.addr == w.addr);
                    if same_addr {
                        if let Some(r) = running.remove(slot) {
                            r.cancel.cancel();
                            let old = r.spec.clone();
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            match start(&app, w) {
                                Ok(n) => {
                                    tracing::info!(
                                        "{} ({slot}) geändert auf {}",
                                        describe(&old),
                                        describe(w)
                                    );
                                    running.insert(slot, n);
                                }
                                Err(e) => {
                                    st.error = Some(format!("{}: {e}", w.addr));
                                    tracing::warn!(
                                        "Port {} konnte nicht geöffnet werden: {e}",
                                        w.addr
                                    );
                                    retry = true;
                                    if let Ok(n) = start(&app, &old) {
                                        running.insert(slot, n);
                                    }
                                }
                            }
                        }
                    } else {
                        match start(&app, w) {
                            Ok(n) => {
                                tracing::info!("{} ({slot}) lauscht", describe(w));
                                if let Some(old) = running.insert(slot, n) {
                                    old.cancel.cancel();
                                }
                            }
                            Err(e) => {
                                st.error = Some(format!("{}: {e}", w.addr));
                                tracing::warn!(
                                    "Port {} ({slot}) konnte nicht geöffnet werden: {e}",
                                    w.addr
                                );
                                retry = true;
                            }
                        }
                    }
                }
                (None, None) => {}
            }
            if let Some(r) = running.get(slot) {
                st.active = Some(describe(&r.spec));
                st.https = matches!(r.spec.mode, Mode::CacheTls | Mode::Admin { https: true });
            }
            app.listeners.lock().unwrap().insert(slot, st);
        }
        tokio::select! {
            r = rx.changed() => if r.is_err() { break },
            _ = tokio::time::sleep(Duration::from_secs(if retry { RETRY_SECS } else { 3600 })) => {}
            _ = app.shutdown.cancelled() => break,
        }
        tokio::time::sleep(Duration::from_millis(150)).await; // Änderungen bündeln
    }
    for r in running.values() {
        r.cancel.cancel();
    }
}

struct ConnGuard<'a>(&'a std::sync::atomic::AtomicU64);

impl<'a> ConnGuard<'a> {
    fn new(c: &'a std::sync::atomic::AtomicU64) -> Self {
        c.fetch_add(1, Relaxed);
        Self(c)
    }
}

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

async fn accept_loop(app: Arc<App>, listener: TcpListener, mode: Mode, cancel: CancellationToken) {
    let admin_sem = Arc::new(Semaphore::new(ADMIN_MAX_CONNS));
    let mut last_warn: Option<Instant> = None;
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    // z. B. zu viele offene Dateien: nicht im Kreis drehen
                    if last_warn.is_none_or_older(10) {
                        tracing::warn!("Verbindung annehmen fehlgeschlagen: {e}");
                        last_warn = Some(Instant::now());
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            _ = cancel.cancelled() => return,
        };
        let sem = match mode {
            Mode::Admin { .. } => admin_sem.clone(),
            _ => app.conn_sem.clone(),
        };
        let Ok(permit) = sem.try_acquire_owned() else {
            // Überlast: sofort abweisen statt unbegrenzt Speicher zu belegen
            app.metrics.conn_rejected.fetch_add(1, Relaxed);
            drop(stream);
            continue;
        };
        tune(&stream);
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let metrics = app.metrics.clone();
            let _g = ConnGuard::new(&metrics.active_conns);
            if let Err(e) = connection(app, stream, peer, mode).await {
                tracing::debug!("{peer}: {e}");
            }
        });
    }
}

trait OlderThan {
    fn is_none_or_older(&self, secs: u64) -> bool;
}

impl OlderThan for Option<Instant> {
    fn is_none_or_older(&self, secs: u64) -> bool {
        match self {
            None => true,
            Some(t) => t.elapsed() >= Duration::from_secs(secs),
        }
    }
}

fn http() -> http1::Builder {
    let mut b = http1::Builder::new();
    b.timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .keep_alive(true);
    b
}

async fn connection(
    app: Arc<App>,
    stream: TcpStream,
    peer: SocketAddr,
    mode: Mode,
) -> anyhow::Result<()> {
    match mode {
        Mode::Cache => {
            let svc = service_fn(move |req| crate::proxy::handle(app.clone(), peer, req));
            http().serve_connection(TokioIo::new(stream), svc).await?;
        }
        Mode::CacheTls => {
            let acceptor = app.tls.acceptor();
            let tls =
                tokio::time::timeout(Duration::from_secs(15), acceptor.accept(stream)).await??;
            let svc = service_fn(move |req| crate::proxy::handle(app.clone(), peer, req));
            http().serve_connection(TokioIo::new(tls), svc).await?;
        }
        Mode::Admin { https } => {
            if !https {
                let svc = service_fn(move |req| admin::handle(app.clone(), peer, false, req));
                http().serve_connection(TokioIo::new(stream), svc).await?;
                return Ok(());
            }
            // Ein Port für beides: TLS beginnt mit dem Byte 0x16, alles andere ist unverschlüsselt.
            let mut first = [0u8; 1];
            let n =
                tokio::time::timeout(Duration::from_secs(10), stream.peek(&mut first)).await??;
            if n == 0 {
                return Ok(());
            }
            if first[0] == 0x16 {
                let acceptor = app.tls.acceptor();
                let tls = tokio::time::timeout(Duration::from_secs(15), acceptor.accept(stream))
                    .await??;
                let svc = service_fn(move |req| admin::handle(app.clone(), peer, true, req));
                http().serve_connection(TokioIo::new(tls), svc).await?;
            } else if peer.ip().is_loopback() {
                // Vom Server selbst bleibt HTTP erlaubt (Einrichtung, Notfall)
                let svc = service_fn(move |req| admin::handle(app.clone(), peer, false, req));
                http().serve_connection(TokioIo::new(stream), svc).await?;
            } else {
                let mut stream = stream;
                admin::redirect_to_https(&mut stream, &app).await;
                let _ = stream.shutdown().await;
            }
        }
    }
    Ok(())
}

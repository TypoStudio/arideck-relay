//! The relay at work: one listener, TLS only, told apart by the ClientHello's
//! server name.
//!
//! - **A service's name** (`<label>.<suffix>`): a browser. The connection's bytes, the hello first,
//!   go to that label's tunnel **unread** — the relay never ends a service's TLS.
//! - **The relay's own name** (`name` in the config): the relay ends this TLS, with its own
//!   certificate ([`crate::cert`]), and takes a WebSocket ([`ari_relay_proto::ws`]):
//!   - `/v1/tunnel`: a host's tunnel. Its first message registers its labels; then it carries streams.
//!   - `/v1/join`: an Ari Deck guest joining a shared app. The outer Noise is undone here; the guest's
//!     own Noise with the host goes through unread.
//!
//!   The TLS and the WebSocket only get through firewalls: inside, the same Noise channels pin the
//!   relay's key, so a proxy that ends the TLS learns nothing and cannot pose as the relay. An
//!   `acme-tls/1` handshake for the own name is a CA's validation: answered, then closed.
//! - **Any other name**, or no name: a TLS alert, then the end.
//!
//! Every wait has a bound: the first byte, the hello and the handshakes are timed,
//! connections not routed yet are counted in all and per address, routed guests per address and per
//! label, tunnels in all, tunnel attempts per address and minute. A routed guest's stream that moves
//! no byte for `idle` is closed. What is logged: tunnels (by host key), registrations, and bytes per
//! label; never a guest's address, never content.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ari_relay_proto::frame::{Entrance, Frame, Open, Outcome};
use ari_relay_proto::mux::{Event, Mux, Role};
use ari_relay_proto::noise::{self, join_status, ChannelReader, ChannelWriter, Keypair, KEY_LEN};
use ari_relay_proto::ws;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::{timeout, Instant};

use crate::cert::{self, Resolver};
use crate::config::{encode_key, Checked, Limits};
use crate::hello;
use crate::limits::{ip_key, Counter, Guard, Rate};
use crate::log;
use crate::registry::Registry;
use crate::usage::Usage;

/// A fatal `unrecognized_name` alert (TLS 1.2 record framing, which every client reads): what a
/// browser gets for a name the relay does not route.
pub const UNRECOGNIZED_NAME: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x70];
/// A fatal TLS `access_denied` alert: for a name whose host used up its month (`usage`).
pub const ACCESS_DENIED: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31];

/// Why the relay sends a `GOAWAY`. The proto names no reasons; these are the relay's.
pub use ari_relay_proto::frame::goaway;

/// How long a tunnel is kept after its last word (`REGISTERED` with nothing granted, `GOAWAY`), so
/// the word goes out before the connection closes.
const LINGER: Duration = Duration::from_millis(500);
const REGISTRATION_WINDOW: Duration = Duration::from_secs(60);
const COPY_BUF: usize = 16 * 1024;

/// A running relay. Dropping it stops it too (the listeners and every connection go), but
/// [`Relay::shutdown`] first tells the tunnels.
pub struct Relay {
    addr: SocketAddr,
    shared: Arc<Shared>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

#[derive(Clone)]
struct Route {
    tunnel: u64,
    mux: Mux,
}

/// Bytes per label since the last flush into the usage file.
#[derive(Default)]
struct Traffic {
    from_guests: AtomicU64,
    to_guests: AtomicU64,
}

struct Shared {
    key: Keypair,
    /// The relay's own name, its certificate, and the TLS acceptor for it.
    name: String,
    reserved: Vec<String>,
    own: Arc<Resolver>,
    acceptor: tokio_rustls::TlsAcceptor,
    suffix: String,
    limits: Limits,
    registry: Registry,
    routes: Mutex<HashMap<String, Route>>,
    /// Every tunnel past its handshake, to tell them when the relay stops.
    tunnels_live: Mutex<HashMap<u64, Mux>>,
    /// Set when the relay starts to stop: a tunnel told `GOAWAY` comes straight back, and must find
    /// the door shut rather than a relay about to go (seen with the relay in Docker).
    closing: std::sync::atomic::AtomicBool,
    next_tunnel: AtomicU64,
    pending: Arc<Counter<IpAddr>>,
    guests_by_ip: Arc<Counter<IpAddr>>,
    guests_by_label: Arc<Counter<String>>,
    tunnels: Arc<Counter<()>>,
    registrations: Rate,
    /// Bytes counted since the last flush into the usage file, per label.
    traffic: Mutex<HashMap<String, Arc<Traffic>>>,
    /// Bytes flushed since the last traffic line, per label.
    logged: Mutex<HashMap<String, [u64; 2]>>,
    usage: Usage,
    stop: watch::Receiver<bool>,
}

impl Relay {
    /// Binds the listeners and starts. `key` is the relay's static key (hosts and guests pin its
    /// public half). Fails when an address cannot be bound or the state file cannot be read.
    pub async fn start(checked: Checked, key: Keypair) -> Result<Relay, String> {
        let Checked { config, name, reserved, suffix, grants, trusted, usage_file, caps, names } = checked;
        let mut registry = Registry::open(&config.state_file, &grants, &trusted)?.with_name_limits(names);
        let usage = Usage::open(&usage_file, caps)?;
        if config.dev_trust_every_host {
            crate::log!("relay: dev_trust_every_host — every host key is trusted (a local trial only)");
            registry = registry.trusting_every_host();
        }
        let listener = TcpListener::bind(config.listen).await.map_err(|e| format!("listen {}: {e}", config.listen))?;
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let (own, keeping) = cert::start(&name, &config.certificate)?;
        let acceptor = own.acceptor();
        let limits = config.limits.clone();
        let (stop, stop_rx) = watch::channel(false);
        let shared = Arc::new(Shared {
            key,
            name,
            reserved,
            own,
            acceptor,
            suffix,
            registry,
            routes: Mutex::new(HashMap::new()),
            tunnels_live: Mutex::new(HashMap::new()),
            closing: std::sync::atomic::AtomicBool::new(false),
            next_tunnel: AtomicU64::new(1),
            pending: Counter::new(limits.pending_total, limits.pending_per_ip),
            guests_by_ip: Counter::new(usize::MAX, limits.guests_per_ip),
            guests_by_label: Counter::new(usize::MAX, limits.guests_per_label),
            tunnels: Counter::new(limits.tunnels, usize::MAX),
            registrations: Rate::new(limits.registrations_per_minute, REGISTRATION_WINDOW),
            traffic: Mutex::new(HashMap::new()),
            logged: Mutex::new(HashMap::new()),
            usage,
            stop: stop_rx,
            limits,
        });
        let mut tasks = vec![tokio::spawn(accept_loop(Arc::clone(&shared), listener))];
        tasks.push(tokio::spawn(traffic_loop(Arc::clone(&shared))));
        tasks.push(tokio::spawn(usage_loop(Arc::clone(&shared))));
        tasks.push(tokio::spawn(until_stopped(stop_rx_for(&shared), keeping)));
        log!("relay: listening on {addr}, own name {}, names *.{}, key {}, {} labels bound", shared.name, shared.suffix, encode_key(&shared.key.public), shared.registry.bound());
        Ok(Relay { addr, shared, stop, tasks })
    }

    /// Whether the relay's own certificate is in place: until it is, tunnels and guests cannot
    /// come in (service names go through regardless).
    pub fn certificate_ready(&self) -> watch::Receiver<bool> {
        self.shared.own.ready()
    }

    /// Where browsers, guests and tunnels come in.
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn public_key(&self) -> [u8; KEY_LEN] {
        self.shared.key.public
    }

    /// Tunnels up now.
    pub fn tunnels(&self) -> usize {
        self.shared.tunnels_live.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Tells every tunnel the relay is going (`GOAWAY`), stops listening and closes every
    /// connection.
    pub async fn shutdown(self) {
        self.shared.closing.store(true, Ordering::SeqCst);
        let tunnels: Vec<Mux> = self.shared.tunnels_live.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
        let told = async {
            for mux in &tunnels {
                mux.control(Frame::GoAway(goaway::SHUTDOWN)).await;
            }
        };
        let _ = timeout(Duration::from_secs(1), told).await;
        if !tunnels.is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        self.stop.send_replace(true);
        for task in self.tasks {
            let _ = task.await;
        }
        for mux in tunnels {
            mux.close("the relay stopped");
        }
        log!("relay: stopped");
    }
}

fn stop_rx_for(shared: &Arc<Shared>) -> watch::Receiver<bool> {
    shared.stop.clone()
}

/// Runs `task` until the relay stops; then ends it.
async fn until_stopped(stop: watch::Receiver<bool>, task: JoinHandle<()>) {
    stopped(stop).await;
    task.abort();
}

/// Resolves once the relay is stopping (or its owner is gone).
async fn stopped(mut stop: watch::Receiver<bool>) {
    while !*stop.borrow_and_update() {
        if stop.changed().await.is_err() {
            return;
        }
    }
}

async fn accept_loop(shared: Arc<Shared>, listener: TcpListener) {
    let stop = shared.stop.clone();
    tokio::pin! { let stopping = stopped(stop); }
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    tokio::spawn(connection(Arc::clone(&shared), stream, peer));
                }
                Err(e) => {
                    // Out of descriptors and the like: wait a little rather than spin.
                    log!("relay: accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            _ = &mut stopping => return,
        }
    }
}

async fn traffic_loop(shared: Arc<Shared>) {
    let stop = shared.stop.clone();
    tokio::pin! { let stopping = stopped(stop); }
    let every = shared.limits.traffic_log();
    let mut tick = tokio::time::interval_at(Instant::now() + every, every);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = &mut stopping => return,
        }
        let logged: Vec<(String, [u64; 2])> = shared.logged.lock().unwrap_or_else(|e| e.into_inner()).drain().collect();
        for (label, [inbound, outbound]) in logged {
            if inbound + outbound > 0 {
                log!("traffic {label}: {inbound} bytes from guests, {outbound} bytes to guests");
            }
        }
    }
}

/// Every `usage_flush`, and once more when the relay stops: the counted bytes into the usage file
/// (by the key each label is bound to) and toward the next traffic line.
async fn usage_loop(shared: Arc<Shared>) {
    let stop = shared.stop.clone();
    tokio::pin! { let stopping = stopped(stop); }
    let every = shared.limits.usage_flush();
    let mut tick = tokio::time::interval_at(Instant::now() + every, every);
    loop {
        let last = tokio::select! {
            _ = tick.tick() => false,
            _ = &mut stopping => true,
        };
        shared.flush_usage();
        if last {
            return;
        }
    }
}

/// One accepted connection, from its first byte to its end. Over the not-yet-routed limits it is
/// closed at once.
async fn connection(shared: Arc<Shared>, stream: TcpStream, peer: SocketAddr) {
    let peer = SocketAddr::new(peer.ip().to_canonical(), peer.port());
    let ip = ip_key(peer.ip());
    let Some(pending) = shared.pending.acquire(ip) else { return };
    let _ = stream.set_nodelay(true);
    let stop = shared.stop.clone();
    tokio::select! {
        _ = route(&shared, stream, peer, ip, pending) => {}
        _ = stopped(stop) => {}
    }
}

async fn route(shared: &Arc<Shared>, mut stream: TcpStream, peer: SocketAddr, ip: IpAddr, pending: Guard<IpAddr>) {
    let limits = &shared.limits;
    let mut first = [0u8; 1];
    if !matches!(timeout(limits.handshake(), stream.read_exact(&mut first)).await, Ok(Ok(_))) {
        return;
    }
    // TLS only: a ClientHello's record. Everything else is closed at once.
    if first[0] == 0x16 {
        tls(shared, stream, peer, ip, pending).await
    }
}

impl Shared {
    /// The counted bytes into the usage file and the traffic lines' tally.
    fn flush_usage(&self) {
        let labels: Vec<(String, Arc<Traffic>)> = self.traffic.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(l, t)| (l.clone(), Arc::clone(t))).collect();
        let mut counted = Vec::new();
        {
            let mut logged = self.logged.lock().unwrap_or_else(|e| e.into_inner());
            for (label, traffic) in labels {
                let bytes = [traffic.from_guests.swap(0, Ordering::Relaxed), traffic.to_guests.swap(0, Ordering::Relaxed)];
                if bytes == [0, 0] {
                    continue;
                }
                let tally = logged.entry(label.clone()).or_default();
                tally[0] += bytes[0];
                tally[1] += bytes[1];
                if let Some(host) = self.registry.host_of(&label) {
                    counted.push((encode_key(&host), label, bytes));
                }
            }
        }
        if let Err(e) = self.usage.record(&counted, crate::log::unix_now()) {
            log!("usage: {}: {e}; the bytes stay counted in memory", self.usage.path().display());
        }
    }

    /// `host`'s standing this month, its bytes not flushed yet included.
    fn standing(&self, host: &[u8; KEY_LEN]) -> crate::usage::Standing {
        let labels = self.registry.labels_of(host);
        let traffic = self.traffic.lock().unwrap_or_else(|e| e.into_inner());
        let unflushed: u64 = labels.iter().filter_map(|l| traffic.get(l)).map(|t| t.from_guests.load(Ordering::Relaxed) + t.to_guests.load(Ordering::Relaxed)).sum();
        drop(traffic);
        self.usage.standing(host, unflushed, crate::log::unix_now())
    }

    /// Whether the host holding `label` used up its month: no new guest for it.
    fn over_cap(&self, label: &str) -> bool {
        self.registry.host_of(label).is_some_and(|host| self.standing(&host).over())
    }

    fn route_of(&self, label: &str) -> Option<Route> {
        self.routes.lock().unwrap_or_else(|e| e.into_inner()).get(label).filter(|r| !r.mux.is_closed()).cloned()
    }

    fn traffic_of(&self, label: &str) -> Arc<Traffic> {
        Arc::clone(self.traffic.lock().unwrap_or_else(|e| e.into_inner()).entry(label.to_string()).or_default())
    }

    /// The places a routed guest holds, or `None` over a limit.
    fn guest_places(&self, ip: IpAddr, label: &str) -> Option<(Guard<IpAddr>, Guard<String>)> {
        Some((self.guests_by_ip.acquire(ip)?, self.guests_by_label.acquire(label.to_string())?))
    }
}

/// A TLS connection: the hello's server name says whose it is. The relay's own name is ended here
/// ([`own`]); a service's goes through unread ([`web`]); anything else gets an alert.
async fn tls(shared: &Arc<Shared>, mut stream: TcpStream, peer: SocketAddr, ip: IpAddr, pending: Guard<IpAddr>) {
    let limits = &shared.limits;
    let Ok(Ok((hello, raw))) = timeout(limits.handshake(), hello::read(&mut stream, 0x16, limits.hello_max)).await else { return };
    if hello.server_name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(&shared.name)) {
        return own(shared, stream, raw, peer, ip, pending).await;
    }
    web(shared, stream, hello, raw, peer, ip, pending).await
}

/// The relay's own name: its TLS, a WebSocket, then a host's tunnel or a share guest by the path —
/// all within the handshake's time. A CA's `acme-tls/1` validation ends with its handshake.
async fn own(shared: &Arc<Shared>, stream: TcpStream, raw: Vec<u8>, peer: SocketAddr, ip: IpAddr, pending: Guard<IpAddr>) {
    let limits = &shared.limits;
    let opened = async {
        let tls = shared.acceptor.accept(Rewind { already: raw, at: 0, inner: stream }).await.ok()?;
        if tls.get_ref().1.alpn_protocol() == Some(ari_acme::ACME_TLS_ALPN) {
            return None;
        }
        let (path, mut pipe) = ws::accept(tls, Some(&shared.name), &[ws::PATH_TUNNEL, ws::PATH_JOIN]).await.ok()?;
        // The wire's own preamble, inside: it must say what the path said.
        let mut preamble = [0u8; 8];
        pipe.read_exact(&mut preamble).await.ok()?;
        let tunnel = match path.as_str() {
            ws::PATH_TUNNEL if &preamble == noise::PREAMBLE_HOST => true,
            ws::PATH_JOIN if &preamble == noise::PREAMBLE_JOIN => false,
            _ => return None,
        };
        Some((tunnel, pipe))
    };
    let Ok(Some((is_tunnel, pipe))) = timeout(limits.handshake(), opened).await else { return };
    if is_tunnel {
        tunnel(shared, pipe, ip, pending).await
    } else {
        join(shared, pipe, peer, ip, pending).await
    }
}

/// A connection's first bytes, read already, then the rest: what the TLS acceptor reads.
struct Rewind {
    already: Vec<u8>,
    at: usize,
    inner: TcpStream,
}

impl AsyncRead for Rewind {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<io::Result<()>> {
        if self.at < self.already.len() {
            let n = (self.already.len() - self.at).min(buf.remaining());
            let at = self.at;
            buf.put_slice(&self.already[at..at + n]);
            self.at += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Rewind {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A browser: the hello names the label; its bytes and all that follow go to the label's tunnel,
/// unread.
async fn web(shared: &Arc<Shared>, mut stream: TcpStream, hello: hello::Hello, raw: Vec<u8>, peer: SocketAddr, ip: IpAddr, pending: Guard<IpAddr>) {
    let limits = &shared.limits;
    let label = hello.server_name.as_deref().and_then(|name| hello::label_of(name, &shared.suffix));
    let Some((label, route)) = label.and_then(|l| shared.route_of(&l).map(|r| (l, r))) else {
        let _ = timeout(limits.handshake(), async {
            stream.write_all(&UNRECOGNIZED_NAME).await?;
            stream.shutdown().await
        })
        .await;
        return;
    };
    if shared.over_cap(&label) {
        // The host's month is used up. The relay holds no certificate for the name, so no page can say
        // so: the browser gets an alert and shows a connection error.
        let _ = timeout(limits.handshake(), async {
            stream.write_all(&ACCESS_DENIED).await?;
            stream.shutdown().await
        })
        .await;
        return;
    }
    let Some(places) = shared.guest_places(ip, &label) else { return };
    let open = Open { entrance: Entrance::Web, label: label.clone(), peer, app_ref: None };
    let Ok(mut up) = route.mux.open(open).await else { return };
    drop(pending);
    let traffic = shared.traffic_of(&label);
    if !matches!(timeout(limits.handshake(), up.write_all(&raw)).await, Ok(Ok(()))) {
        return;
    }
    traffic.from_guests.fetch_add(raw.len() as u64, Ordering::Relaxed);
    let activity = Activity::new();
    let (gr, gw) = stream.into_split();
    let (hr, hw) = tokio::io::split(up);
    pipe(copy(gr, hw, &traffic.from_guests, &activity), copy(hr, gw, &traffic.to_guests, &activity), &activity, limits.idle()).await;
    drop(places);
}

/// A share guest: the outer Noise names the label and the app; the guest's own bytes go to the
/// label's tunnel, which hands them to that app.
async fn join<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(shared: &Arc<Shared>, stream: S, peer: SocketAddr, ip: IpAddr, pending: Guard<IpAddr>) {
    let limits = &shared.limits;
    let Ok(Ok(request)) = timeout(limits.handshake(), noise::relay_read_join(stream, &shared.key)).await else { return };
    let label = request.label.clone();
    let app_ref = request.app_ref;
    let refuse = |request: noise::JoinRequest<S>, status: u8| async move {
        let _ = timeout(limits.handshake(), request.answer(status)).await;
    };
    let Some(route) = shared.route_of(&label) else { return refuse(request, join_status::NO_HOST).await };
    if shared.over_cap(&label) {
        return refuse(request, join_status::QUOTA).await;
    }
    let Some(places) = shared.guest_places(ip, &label) else { return refuse(request, join_status::LIMIT).await };
    let open = Open { entrance: Entrance::Share, label: label.clone(), peer, app_ref: Some(app_ref) };
    // The stream is opened before the guest hears OK, so OK means a host is on the other end.
    let Ok(up) = route.mux.open(open).await else { return refuse(request, join_status::NO_HOST).await };
    let Ok(Ok((reader, writer))) = timeout(limits.handshake(), request.answer(join_status::OK)).await else { return };
    drop(pending);
    let traffic = shared.traffic_of(&label);
    let activity = Activity::new();
    let (hr, hw) = tokio::io::split(up);
    pipe(from_channel(reader, hw, &traffic.from_guests, &activity), to_channel(hr, writer, &traffic.to_guests, &activity), &activity, limits.idle()).await;
    drop(places);
}

/// When bytes last moved, either way.
struct Activity {
    start: Instant,
    last_ms: AtomicU64,
}

impl Activity {
    fn new() -> Activity {
        Activity { start: Instant::now(), last_ms: AtomicU64::new(0) }
    }
    fn touch(&self) {
        self.last_ms.store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
    fn last(&self) -> Instant {
        self.start + Duration::from_millis(self.last_ms.load(Ordering::Relaxed))
    }
}

/// Runs both directions until both have ended, either fails, or nothing moved for `idle`. A
/// direction that ends cleanly passes its end on (a half close) and the other goes on.
async fn pipe(up: impl Future<Output = io::Result<()>>, down: impl Future<Output = io::Result<()>>, activity: &Activity, idle: Duration) {
    tokio::pin!(up, down);
    let (mut up_done, mut down_done) = (false, false);
    while !(up_done && down_done) {
        let quiet_until = activity.last() + idle;
        tokio::select! {
            r = &mut up, if !up_done => {
                if r.is_err() { return; }
                up_done = true;
            }
            r = &mut down, if !down_done => {
                if r.is_err() { return; }
                down_done = true;
            }
            _ = tokio::time::sleep_until(quiet_until) => {
                if activity.last() + idle <= Instant::now() {
                    return;
                }
            }
        }
    }
}

/// Bytes from `r` to `w`, counted; `w` is shut down at `r`'s end.
async fn copy<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: W, count: &AtomicU64, activity: &Activity) -> io::Result<()> {
    let mut buf = vec![0u8; COPY_BUF];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            return w.shutdown().await;
        }
        activity.touch();
        w.write_all(&buf[..n]).await?;
        count.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// A share guest's bytes, out of the outer Noise, to the host. The guest's end (or a message that
/// does not decrypt — the channel cannot be read past one) ends this direction.
async fn from_channel<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: ChannelReader<R>, mut w: W, count: &AtomicU64, activity: &Activity) -> io::Result<()> {
    while let Ok(plain) = r.recv().await {
        if plain.is_empty() {
            continue;
        }
        activity.touch();
        w.write_all(&plain).await?;
        count.fetch_add(plain.len() as u64, Ordering::Relaxed);
    }
    w.shutdown().await
}

/// The host's bytes into the outer Noise, to the share guest.
async fn to_channel<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut r: R, mut w: ChannelWriter<W>, count: &AtomicU64, activity: &Activity) -> io::Result<()> {
    let mut buf = vec![0u8; noise::CHUNK];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            return w.shutdown().await;
        }
        activity.touch();
        w.send(&buf[..n]).await?;
        count.fetch_add(n as u64, Ordering::Relaxed);
    }
}

/// A tunnel's hold on the relay: its routes and its place among the tunnels, all given back on drop
/// (the tunnel's handler ended, whichever way), and its multiplexer closed.
struct TunnelEntry {
    shared: Arc<Shared>,
    id: u64,
    labels: Vec<String>,
    mux: Mux,
    _place: Option<Guard<()>>,
}

impl Drop for TunnelEntry {
    fn drop(&mut self) {
        {
            let mut routes = self.shared.routes.lock().unwrap_or_else(|e| e.into_inner());
            for label in &self.labels {
                if routes.get(label).is_some_and(|r| r.tunnel == self.id) {
                    routes.remove(label);
                }
            }
        }
        self.shared.tunnels_live.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.id);
        self.mux.close("the relay let the tunnel go");
    }
}

/// What becomes of each label of a `REGISTER`.
async fn registrations(shared: &Arc<Shared>, host: [u8; KEY_LEN], labels: Vec<(String, Vec<u8>)>, room: bool) -> Vec<(String, Outcome)> {
    let shared2 = Arc::clone(shared);
    let decided = tokio::task::spawn_blocking(move || {
        let mut out: Vec<(String, Outcome)> = Vec::with_capacity(labels.len());
        for (i, (label, code)) in labels.into_iter().enumerate() {
            let outcome = if out.iter().any(|(l, _)| *l == label) {
                Outcome::Malformed
            } else if shared2.reserved.contains(&label) {
                // The relay's own name under the suffix, or a label the operator keeps: no host's.
                Outcome::NotAllowed
            } else if !room || i >= shared2.limits.labels_per_tunnel {
                Outcome::Limit
            } else {
                shared2.registry.register(&host, &label, &code)
            };
            out.push((label, outcome));
        }
        out
    })
    .await;
    decided.unwrap_or_default()
}

/// A host's tunnel: the handshake, the `REGISTER`, then streams until either side ends it.
async fn tunnel<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(shared: &Arc<Shared>, stream: S, ip: IpAddr, pending: Guard<IpAddr>) {
    if shared.closing.load(Ordering::SeqCst) || !shared.registrations.allow(ip) {
        return;
    }
    let limits = &shared.limits;
    let opened = async {
        let (host, (mut reader, writer)) = noise::relay_accept_host(stream, &shared.key).await?;
        let first = reader.recv().await?;
        io::Result::Ok((host, reader, writer, first))
    };
    let Ok(Ok((host, reader, writer, first))) = timeout(limits.tunnel_handshake(), opened).await else { return };
    let asked = match Frame::decode(&first) {
        Some(Frame::Register(asked)) => asked,
        Some(Frame::UsageAsk) => {
            let s = shared.standing(&host);
            log!("usage asked by host {}: {} of {}", encode_key(&host), s.used, s.cap.map_or("no cap".to_string(), |c| c.to_string()));
            let (mux, _events) = Mux::start(reader, writer, Role::Relay, limits.mux());
            mux.control(Frame::Usage(ari_relay_proto::frame::Usage { used: s.used, cap: s.cap.unwrap_or(0), resets_at: s.resets_at })).await;
            drop(pending);
            let _ = timeout(LINGER, mux.closed()).await;
            mux.close("answered");
            return;
        }
        Some(Frame::Check(labels)) => {
            // Advice before a REGISTER: what it would come to, nothing bound; then the tunnel ends.
            let outcomes: Vec<(String, Outcome)> = labels.into_iter().map(|l| {
                // The relay's own name under the suffix, or a reserved label, is no host's: taken.
                let o = if shared.reserved.contains(&l) { Outcome::Taken } else { shared.registry.peek(&host, &l) };
                (l, o)
            }).collect();
            let said: Vec<String> = outcomes.iter().map(|(l, o)| format!("{l} {}", o.code())).collect();
            log!("check from host {}: {}", encode_key(&host), said.join(", "));
            let (mux, _events) = Mux::start(reader, writer, Role::Relay, limits.mux());
            mux.control(Frame::Registered(outcomes)).await;
            drop(pending);
            let _ = timeout(LINGER, mux.closed()).await;
            mux.close("checked");
            return;
        }
        _ => return,
    };
    let place = shared.tunnels.acquire(());
    let outcomes = registrations(shared, host, asked, place.is_some()).await;
    let granted: Vec<String> = outcomes.iter().filter(|(_, o)| *o == Outcome::Ok).map(|(l, _)| l.clone()).collect();

    let (mux, mut events) = Mux::start(reader, writer, Role::Relay, limits.mux());
    let id = shared.next_tunnel.fetch_add(1, Ordering::Relaxed);
    let entry = TunnelEntry { shared: Arc::clone(shared), id, labels: granted.clone(), mux: mux.clone(), _place: place };
    shared.tunnels_live.lock().unwrap_or_else(|e| e.into_inner()).insert(id, mux.clone());
    let host_name = encode_key(&host);
    let said: Vec<String> = outcomes.iter().map(|(l, o)| format!("{l} {}", o.code())).collect();
    log!("tunnel {id} from host {host_name}: {}", if said.is_empty() { "no labels".to_string() } else { said.join(", ") });
    // The answer goes out before the routes are in, so no stream is opened on a tunnel before its
    // REGISTERED.
    mux.control(Frame::Registered(outcomes)).await;
    drop(pending);
    let replaced: Vec<Mux> = {
        let mut routes = shared.routes.lock().unwrap_or_else(|e| e.into_inner());
        let mut old: Vec<Route> = Vec::new();
        for label in &granted {
            if let Some(prev) = routes.insert(label.clone(), Route { tunnel: id, mux: mux.clone() }) {
                if !old.iter().any(|o| o.tunnel == prev.tunnel) {
                    old.push(prev);
                }
            }
        }
        old.into_iter().map(|r| r.mux).collect()
    };
    for old in replaced {
        tokio::spawn(async move {
            let _ = timeout(LINGER, old.control(Frame::GoAway(goaway::REPLACED))).await;
            tokio::time::sleep(LINGER).await;
            old.close("replaced by a newer tunnel of the same host");
        });
    }

    if granted.is_empty() {
        let _ = timeout(LINGER, mux.closed()).await;
        return;
    }
    // After the REGISTER the host has nothing more to say on the tunnel itself but GOAWAY: every
    // event ends it. (Pings, windows and stream frames are the multiplexer's and never come here.)
    tokio::select! {
        event = events.recv() => {
            if !matches!(event, None | Some(Event::Control(Frame::GoAway(_)))) {
                // A second REGISTER, or anything else the relay does not take.
                let _ = timeout(LINGER, mux.control(Frame::GoAway(goaway::PROTOCOL))).await;
                tokio::time::sleep(LINGER).await;
            }
        }
        _ = mux.closed() => {}
    }
    log!("tunnel {id} from host {host_name}: closed ({})", mux.why().unwrap_or_else(|| "the host left".into()));
    drop(entry);
}

//! Many streams over one tunnel. Only the relay opens streams (a guest came); the
//! host accepts them. Every stream has a window: a side sends at most that many bytes the other has
//! not yet credited back with `WINDOW`, so one slow guest holds only its own bytes. A peer that sends
//! past a window, sends a malformed frame or stays silent past `dead_after` loses the tunnel.
//!
//! A stream is handed out as a [`DuplexStream`]: what is written to it goes to the other side, what
//! the other side sends is read from it, and its end is the other side's `FIN`.
//!
//! The window is a constant of the protocol (256 KiB, [`Config::default`]): it is not negotiated, and
//! each side holds the other to its own. Both ends must use the same value.

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, watch, Semaphore};

use crate::frame::{reset, Frame, Open, DATA_MAX};
use crate::noise::{ChannelReader, ChannelWriter};

#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Bytes a side may send on one stream before the other credits them back.
    pub window: u32,
    /// Streams open at once on this tunnel; more are reset.
    pub max_streams: usize,
    /// Nothing sent for this long: a `PING`.
    pub ping_every: Duration,
    /// Nothing heard for this long: the tunnel is gone.
    pub dead_after: Duration,
}

impl Default for Config {
    fn default() -> Config {
        Config { window: 256 * 1024, max_streams: 512, ping_every: Duration::from_secs(20), dead_after: Duration::from_secs(60) }
    }
}

/// Which end of the tunnel this is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Opens streams; never accepts an `OPEN`.
    Relay,
    /// Accepts streams; never opens one.
    Host,
}

/// What the tunnel brings to its owner.
#[derive(Debug)]
pub enum Event {
    /// The relay opened a stream (the host's side only).
    Opened(Open, DuplexStream),
    /// A frame of the tunnel itself: `REGISTER`, `REGISTERED`, `GOAWAY`.
    Control(Frame),
}

struct StreamEntry {
    /// Where the other side's bytes go; `None` after its `FIN`.
    inbound: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// Bytes received and not yet credited back.
    outstanding: Arc<AtomicU64>,
    /// Bytes we may still send.
    credit: Arc<Semaphore>,
    cancel: watch::Sender<bool>,
}

struct Inner {
    out: mpsc::Sender<Frame>,
    streams: Mutex<HashMap<u32, StreamEntry>>,
    next: AtomicU32,
    closed: watch::Sender<bool>,
    config: Config,
    role: Role,
    heard: Mutex<Instant>,
    /// Bytes of streams' data, in and out.
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    why: Mutex<Option<String>>,
    dead: AtomicBool,
}

/// One tunnel's multiplexer. Cloning shares it.
#[derive(Clone)]
pub struct Mux {
    inner: Arc<Inner>,
}

impl Inner {
    fn close(&self, why: &str) {
        if self.dead.swap(true, Ordering::SeqCst) {
            return;
        }
        *self.why.lock().unwrap_or_else(|e| e.into_inner()) = Some(why.to_string());
        let streams: Vec<StreamEntry> = self.streams.lock().unwrap_or_else(|e| e.into_inner()).drain().map(|(_, s)| s).collect();
        for stream in streams {
            stream.cancel.send_replace(true);
        }
        self.closed.send_replace(true);
    }

    fn remove(&self, id: u32) {
        if let Some(stream) = self.streams.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
            stream.cancel.send_replace(true);
        }
    }

    async fn send(&self, frame: Frame) -> bool {
        !self.dead.load(Ordering::SeqCst) && self.out.send(frame).await.is_ok()
    }
}

impl Mux {
    /// Starts the tunnel's tasks over a channel whose handshake is done. The events come on the
    /// receiver; it ends when the tunnel does.
    pub fn start<R, W>(reader: ChannelReader<R>, writer: ChannelWriter<W>, role: Role, config: Config) -> (Mux, mpsc::Receiver<Event>)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (out, frames) = mpsc::channel(256);
        let (events_tx, events) = mpsc::channel(64);
        let inner = Arc::new(Inner {
            out,
            streams: Mutex::new(HashMap::new()),
            next: AtomicU32::new(1),
            closed: watch::channel(false).0,
            config,
            role,
            heard: Mutex::new(Instant::now()),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            why: Mutex::new(None),
            dead: AtomicBool::new(false),
        });
        tokio::spawn(write_loop(Arc::clone(&inner), writer, frames));
        tokio::spawn(read_loop(Arc::clone(&inner), reader, events_tx));
        tokio::spawn(keep_alive(Arc::clone(&inner)));
        (Mux { inner }, events)
    }

    /// The relay opens a stream toward the host for a guest.
    pub async fn open(&self, open: Open) -> io::Result<DuplexStream> {
        if self.inner.role != Role::Relay {
            return Err(io::Error::other("only the relay opens streams"));
        }
        if self.inner.streams.lock().unwrap_or_else(|e| e.into_inner()).len() >= self.inner.config.max_streams {
            return Err(io::Error::other("too many streams on this tunnel"));
        }
        let id = self.inner.next.fetch_add(1, Ordering::SeqCst);
        if id == 0 {
            return Err(io::Error::other("stream ids spent"));
        }
        let end = spawn_stream(&self.inner, id);
        if !self.inner.send(Frame::Open(id, open)).await {
            self.inner.remove(id);
            return Err(io::Error::other("the tunnel is closed"));
        }
        Ok(end)
    }

    /// Sends a frame of the tunnel itself (`REGISTER`, `REGISTERED`, `GOAWAY`).
    pub async fn control(&self, frame: Frame) -> bool {
        self.inner.send(frame).await
    }

    pub fn close(&self, why: &str) {
        self.inner.close(why);
    }

    pub fn is_closed(&self) -> bool {
        self.inner.dead.load(Ordering::SeqCst)
    }

    /// Why it closed, once it has.
    pub fn why(&self) -> Option<String> {
        self.inner.why.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Waits until the tunnel is closed.
    pub async fn closed(&self) {
        let mut closed = self.inner.closed.subscribe();
        while !*closed.borrow_and_update() {
            if closed.changed().await.is_err() {
                return;
            }
        }
    }

    pub fn streams(&self) -> usize {
        self.inner.streams.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Bytes of stream data received and sent so far.
    pub fn bytes(&self) -> (u64, u64) {
        (self.inner.bytes_in.load(Ordering::Relaxed), self.inner.bytes_out.load(Ordering::Relaxed))
    }
}

async fn write_loop<W: AsyncWrite + Unpin>(inner: Arc<Inner>, mut writer: ChannelWriter<W>, mut frames: mpsc::Receiver<Frame>) {
    let mut closed = inner.closed.subscribe();
    loop {
        // Queued frames first: a `GOAWAY` or `REGISTERED` sent just before `close` still goes out.
        let frame = tokio::select! {
            biased;
            frame = frames.recv() => frame,
            _ = closed.changed() => None,
        };
        let Some(frame) = frame else {
            let _ = tokio::time::timeout(Duration::from_millis(500), async {
                while let Ok(frame) = frames.try_recv() {
                    if writer.send(&frame.encode()).await.is_err() {
                        break;
                    }
                }
            })
            .await;
            break;
        };
        if let Frame::Data(_, bytes) = &frame {
            inner.bytes_out.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        }
        if writer.send(&frame.encode()).await.is_err() {
            inner.close("could not write to the tunnel");
            break;
        }
    }
    let _ = writer.shutdown().await;
}

async fn read_loop<R: AsyncRead + Unpin>(inner: Arc<Inner>, mut reader: ChannelReader<R>, events: mpsc::Sender<Event>) {
    let mut closed = inner.closed.subscribe();
    loop {
        let message = tokio::select! {
            m = reader.recv() => m,
            _ = closed.changed() => return,
        };
        let Ok(message) = message else {
            inner.close("the tunnel ended or sent what does not decrypt");
            return;
        };
        *inner.heard.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
        let Some(frame) = Frame::decode(&message) else {
            inner.close("a malformed frame");
            return;
        };
        if let Err(why) = take(&inner, frame, &events).await {
            inner.close(why);
            return;
        }
    }
}

async fn take(inner: &Arc<Inner>, frame: Frame, events: &mpsc::Sender<Event>) -> Result<(), &'static str> {
    match frame {
        Frame::Data(id, bytes) => {
            inner.bytes_in.fetch_add(bytes.len() as u64, Ordering::Relaxed);
            let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
            // Data for a stream already reset here: dropped (it was in flight).
            let Some(stream) = streams.get(&id) else { return Ok(()) };
            let Some(inbound) = &stream.inbound else { return Err("data after the end of a stream") };
            let outstanding = stream.outstanding.fetch_add(bytes.len() as u64, Ordering::SeqCst) + bytes.len() as u64;
            if outstanding > inner.config.window as u64 {
                return Err("data past a stream's window");
            }
            let _ = inbound.send(bytes);
        }
        Frame::Window(id, add) => {
            let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(stream) = streams.get(&id) {
                if stream.credit.available_permits() as u64 + add as u64 > inner.config.window as u64 {
                    return Err("a window past its size");
                }
                stream.credit.add_permits(add as usize);
            }
        }
        Frame::Fin(id) => {
            if let Some(stream) = inner.streams.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&id) {
                stream.inbound = None;
            }
        }
        Frame::Reset(id, _) => inner.remove(id),
        Frame::Open(id, open) => {
            if inner.role != Role::Host {
                return Err("an OPEN toward the relay");
            }
            let count = {
                let streams = inner.streams.lock().unwrap_or_else(|e| e.into_inner());
                if streams.contains_key(&id) {
                    return Err("an OPEN of a stream already open");
                }
                streams.len()
            };
            if count >= inner.config.max_streams {
                let _ = inner.out.try_send(Frame::Reset(id, reset::LIMIT));
                return Ok(());
            }
            let end = spawn_stream(inner, id);
            if events.try_send(Event::Opened(open, end)).is_err() {
                inner.remove(id);
                let _ = inner.out.try_send(Frame::Reset(id, reset::LIMIT));
            }
        }
        Frame::Ping(n) => {
            let _ = inner.out.try_send(Frame::Pong(n));
        }
        Frame::Pong(_) => {}
        control @ (Frame::Register(_) | Frame::Registered(_) | Frame::Check(_) | Frame::UsageAsk | Frame::Usage(_) | Frame::GoAway(_)) => {
            if events.send(Event::Control(control)).await.is_err() {
                return Err("nobody takes this tunnel's frames");
            }
        }
    }
    Ok(())
}

async fn keep_alive(inner: Arc<Inner>) {
    let mut closed = inner.closed.subscribe();
    let mut n = 0u64;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(inner.config.ping_every) => {}
            _ = closed.changed() => return,
        }
        let heard = *inner.heard.lock().unwrap_or_else(|e| e.into_inner());
        if heard.elapsed() > inner.config.dead_after {
            inner.close("nothing heard from the other side");
            return;
        }
        n += 1;
        let _ = inner.out.try_send(Frame::Ping(n));
    }
}

fn spawn_stream(inner: &Arc<Inner>, id: u32) -> DuplexStream {
    let window = inner.config.window;
    let (ours, theirs) = tokio::io::duplex(window as usize);
    let (from_user, to_user) = tokio::io::split(ours);
    let (tx, rx) = mpsc::unbounded_channel();
    let outstanding = Arc::new(AtomicU64::new(0));
    let credit = Arc::new(Semaphore::new(window as usize));
    let cancel = watch::channel(false).0;
    let live = Arc::new(AtomicU32::new(2));
    inner.streams.lock().unwrap_or_else(|e| e.into_inner()).insert(
        id,
        StreamEntry { inbound: Some(tx), outstanding: Arc::clone(&outstanding), credit: Arc::clone(&credit), cancel: cancel.clone() },
    );
    tokio::spawn(outbound(Arc::clone(inner), id, from_user, credit, cancel.subscribe(), Arc::clone(&live)));
    tokio::spawn(inbound(Arc::clone(inner), id, to_user, rx, outstanding, cancel.subscribe(), live));
    theirs
}

fn done(inner: &Inner, id: u32, live: &AtomicU32) {
    if live.fetch_sub(1, Ordering::SeqCst) == 1 {
        inner.streams.lock().unwrap_or_else(|e| e.into_inner()).remove(&id);
    }
}

/// The user's bytes → `DATA`, within the credit the other side gave.
async fn outbound(inner: Arc<Inner>, id: u32, mut from_user: ReadHalf<DuplexStream>, credit: Arc<Semaphore>, mut cancel: watch::Receiver<bool>, live: Arc<AtomicU32>) {
    let mut buf = vec![0u8; DATA_MAX];
    loop {
        let read = tokio::select! {
            r = from_user.read(&mut buf) => r,
            _ = cancel.changed() => break,
        };
        match read {
            Ok(0) => {
                inner.send(Frame::Fin(id)).await;
                break;
            }
            Err(_) => {
                inner.send(Frame::Reset(id, reset::GONE)).await;
                inner.remove(id);
                break;
            }
            Ok(n) => {
                let permit = tokio::select! {
                    p = credit.acquire_many(n as u32) => p,
                    _ = cancel.changed() => break,
                };
                let Ok(permit) = permit else { break };
                permit.forget();
                if !inner.send(Frame::Data(id, buf[..n].to_vec())).await {
                    break;
                }
            }
        }
    }
    done(&inner, id, &live);
}

/// The other side's `DATA` → the user, crediting back what the user took.
async fn inbound(
    inner: Arc<Inner>,
    id: u32,
    mut to_user: WriteHalf<DuplexStream>,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    outstanding: Arc<AtomicU64>,
    mut cancel: watch::Receiver<bool>,
    live: Arc<AtomicU32>,
) {
    let mut pending: u32 = 0;
    loop {
        let chunk = tokio::select! {
            c = rx.recv() => c,
            _ = cancel.changed() => break,
        };
        let Some(chunk) = chunk else {
            let _ = to_user.shutdown().await;
            break;
        };
        let written = tokio::select! {
            w = to_user.write_all(&chunk) => w,
            _ = cancel.changed() => break,
        };
        if written.is_err() {
            inner.send(Frame::Reset(id, reset::GONE)).await;
            inner.remove(id);
            break;
        }
        outstanding.fetch_sub(chunk.len() as u64, Ordering::SeqCst);
        pending += chunk.len() as u32;
        if pending >= inner.config.window / 4 || rx.is_empty() {
            if !inner.send(Frame::Window(id, pending)).await {
                break;
            }
            pending = 0;
        }
    }
    done(&inner, id, &live);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Entrance;
    use crate::noise::{host_connect, relay_accept_host, Keypair};

    async fn pair(config: Config) -> (Mux, mpsc::Receiver<Event>, Mux, mpsc::Receiver<Event>) {
        let (relay_key, host_key) = (Keypair::generate(), Keypair::generate());
        let (a, b) = tokio::io::duplex(1 << 20);
        let rk = relay_key.clone();
        let relay = tokio::spawn(async move {
            let mut b = b;
            let mut pre = [0u8; 8];
            b.read_exact(&mut pre).await.unwrap();
            relay_accept_host(b, &rk).await.unwrap()
        });
        let (hr, hw) = host_connect(a, &host_key, &relay_key.public).await.unwrap();
        let (_, (rr, rw)) = relay.await.unwrap();
        let (relay, relay_events) = Mux::start(rr, rw, Role::Relay, config);
        let (host, host_events) = Mux::start(hr, hw, Role::Host, config);
        (relay, relay_events, host, host_events)
    }

    fn open() -> Open {
        Open { entrance: Entrance::Web, label: "crm".into(), peer: "203.0.113.7:5000".parse().unwrap(), app_ref: None }
    }

    #[tokio::test]
    async fn a_stream_carries_bytes_both_ways_and_ends() {
        let (relay, _re, _host, mut he) = pair(Config::default()).await;
        let mut guest = relay.open(open()).await.unwrap();
        let Some(Event::Opened(info, mut at_host)) = he.recv().await else { panic!() };
        assert_eq!(info, open());
        // More than a window, to need credit back.
        let big: Vec<u8> = (0..1_000_000u32).map(|i| i as u8).collect();
        let sent = big.clone();
        let writer = tokio::spawn(async move {
            guest.write_all(&sent).await.unwrap();
            guest.shutdown().await.unwrap();
            guest
        });
        let mut got = Vec::new();
        at_host.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, big);
        at_host.write_all(b"answer").await.unwrap();
        at_host.shutdown().await.unwrap();
        let mut guest = writer.await.unwrap();
        let mut back = Vec::new();
        guest.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"answer");
    }

    /// A guest that does not read holds back only its own stream: another stream still runs.
    #[tokio::test]
    async fn a_stalled_stream_does_not_hold_up_another() {
        let (relay, _re, _host, mut he) = pair(Config { window: 64 * 1024, ..Config::default() }).await;
        let _stalled_guest = relay.open(open()).await.unwrap();
        let Some(Event::Opened(_, mut stalled)) = he.recv().await else { panic!() };
        // The host writes far more than the window toward a guest that never reads.
        tokio::spawn(async move {
            let _ = stalled.write_all(&vec![1u8; 4 * 1024 * 1024]).await;
        });
        let mut other = relay.open(open()).await.unwrap();
        let Some(Event::Opened(_, mut at_host)) = he.recv().await else { panic!() };
        tokio::time::timeout(Duration::from_secs(5), async {
            other.write_all(b"ping").await.unwrap();
            let mut b = [0u8; 4];
            at_host.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
        })
        .await
        .expect("the second stream is not held up");
    }

    #[tokio::test]
    async fn control_frames_reach_the_other_side() {
        let (relay, mut re, host, _he) = pair(Config::default()).await;
        host.control(Frame::Register(vec![("crm".into(), vec![])])).await;
        let Some(Event::Control(Frame::Register(labels))) = re.recv().await else { panic!() };
        assert_eq!(labels[0].0, "crm");
        relay.close("done");
        tokio::time::timeout(Duration::from_secs(5), host.closed()).await.expect("the host sees the end");
    }

    #[tokio::test]
    async fn the_host_never_opens_and_streams_are_capped() {
        let (relay, _re, host, mut he) = pair(Config { max_streams: 2, ..Config::default() }).await;
        assert!(host.open(open()).await.is_err());
        let _a = relay.open(open()).await.unwrap();
        let _b = relay.open(open()).await.unwrap();
        assert!(relay.open(open()).await.is_err(), "the relay's own cap");
        let _ = he.recv().await;
        let _ = he.recv().await;
    }

    #[tokio::test]
    async fn closing_the_tunnel_ends_its_streams() {
        let (relay, _re, _host, mut he) = pair(Config::default()).await;
        let mut guest = relay.open(open()).await.unwrap();
        let Some(Event::Opened(_, _at_host)) = he.recv().await else { panic!() };
        relay.close("test");
        let mut b = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(5), guest.read_to_end(&mut b)).await.expect("ends");
        assert!(read.is_ok() || read.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_peer_loses_the_tunnel() {
        let config = Config { ping_every: Duration::from_secs(1), dead_after: Duration::from_secs(3), ..Config::default() };
        let (relay_key, host_key) = (Keypair::generate(), Keypair::generate());
        let (a, b) = tokio::io::duplex(1 << 16);
        let rk = relay_key.clone();
        let relay = tokio::spawn(async move {
            let mut b = b;
            let mut pre = [0u8; 8];
            b.read_exact(&mut pre).await.unwrap();
            relay_accept_host(b, &rk).await.unwrap()
        });
        // The host's channel is kept but nothing runs on it: it never answers a ping.
        let _host = host_connect(a, &host_key, &relay_key.public).await.unwrap();
        let (_, (rr, rw)) = relay.await.unwrap();
        let (relay, _events) = Mux::start(rr, rw, Role::Relay, config);
        tokio::time::timeout(Duration::from_secs(10), relay.closed()).await.expect("closed for silence");
        let why = relay.why().unwrap();
        assert!(why.contains("nothing heard"), "{why}");
    }
}

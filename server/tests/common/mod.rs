//! A relay on 127.0.0.1:0 with a fresh key and state file, its own name's certificate a
//! self-signed one the tests trust, and a fake host built from the proto crate the way the deck
//! builds its own — through TLS and a WebSocket to the relay's own name.

#![allow(dead_code)]

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use std::path::Path;
use std::sync::{Arc, OnceLock};

use ari_relay::config::{create_private, encode_key, hex, Certificate, Config, Grant, Limits, UsageConfig};
use ari_relay::Relay;
use ari_relay_proto::frame::{Frame, Open, Outcome, Usage};
use ari_relay_proto::mux::{self, Event, Mux, Role};
use ari_relay_proto::noise::{host_connect, Keypair};
use ari_relay_proto::ws;
use base64::Engine;
use p256::ecdsa::SigningKey;
use sha2::{Digest, Sha256};
use tokio::io::DuplexStream;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;

pub const SUFFIX: &str = "deck.example.com";
/// The relay's own name in the tests: apart from the suffix, as the design suggests.
pub const NAME: &str = "relay.example.net";

/// The own name's certificate the tests trust: self-signed, made once per test binary.
pub fn own_certificate() -> &'static (Vec<u8>, SigningKey) {
    static CERT: OnceLock<(Vec<u8>, SigningKey)> = OnceLock::new();
    CERT.get_or_init(|| {
        let key = SigningKey::random(&mut rand_core::OsRng);
        (ari_acme::self_signed_der(NAME, &key, 30), key)
    })
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = text.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
}

/// Writes the own name's certificate as the operator's files would be: the chain, and the key
/// owner-only.
pub fn write_certificate_files(dir: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    use std::io::Write;
    let (der, key) = own_certificate();
    let chain = dir.join("relay.pem");
    let key_file = dir.join("relay.key");
    std::fs::write(&chain, pem("CERTIFICATE", der)).unwrap();
    create_private(&key_file).unwrap().write_all(pem("EC PRIVATE KEY", &ari_acme::key_der(key)).as_bytes()).unwrap();
    (chain, key_file)
}

/// A TLS client that trusts only `ca`.
pub fn tls_client(ca: &[u8], alpn: &[&[u8]]) -> tokio_rustls::TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls::pki_types::CertificateDer::from(ca.to_vec())).unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(ari_relay::cert::tls_provider()).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    tokio_rustls::TlsConnector::from(Arc::new(config))
}

/// TLS to the relay's own name (trusting the tests' certificate) at `at`.
pub async fn own_tls(at: SocketAddr) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    tls_to(at, NAME, &own_certificate().0).await
}

pub async fn tls_to(at: SocketAddr, name: &str, ca: &[u8]) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(at).await?;
    let server = rustls::pki_types::ServerName::try_from(name.to_string()).unwrap();
    timeout(WAIT, tls_client(ca, &[b"http/1.1"]).connect(server, tcp)).await?
}

/// The relay's way in for tunnels and share guests: TLS to its own name, then a WebSocket on `path`.
pub async fn wss(at: SocketAddr, path: &str) -> io::Result<DuplexStream> {
    let tls = own_tls(at).await?;
    timeout(WAIT, ws::connect(tls, NAME, path)).await?
}

/// As [`wss`], and the address the relay sees it come from.
pub async fn wss_from(at: SocketAddr, path: &str) -> io::Result<(DuplexStream, SocketAddr)> {
    let tls = own_tls(at).await?;
    let from = tls.get_ref().0.local_addr()?;
    Ok((timeout(WAIT, ws::connect(tls, NAME, path)).await??, from))
}
pub const WAIT: Duration = Duration::from_secs(5);

/// A fresh directory under the target's temp dir for one test.
pub fn scratch(name: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("relay-{name}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub struct Setup {
    pub dir: PathBuf,
    pub key: Keypair,
    pub grants: Vec<(String, String)>,
    pub trusted: Vec<[u8; 32]>,
    pub limits: Limits,
    /// Where the own name's certificate comes from; the tests' self-signed files when `None`.
    pub certificate: Option<Certificate>,
    /// The listen address; any free port on 127.0.0.1 when `None`.
    pub listen: Option<SocketAddr>,
    pub usage: UsageConfig,
}

impl Setup {
    pub fn new(name: &str) -> Setup {
        let limits = Limits { registrations_per_minute: 1000, ..Limits::default() };
        Setup { dir: scratch(name), key: Keypair::generate(), grants: Vec::new(), trusted: Vec::new(), limits, certificate: None, listen: None, usage: UsageConfig::default() }
    }

    pub fn grant(mut self, label: &str, code: &str) -> Setup {
        self.grants.push((label.into(), code.into()));
        self
    }

    pub fn trust(mut self, host: &Keypair) -> Setup {
        self.trusted.push(host.public);
        self
    }

    pub fn config(&self) -> Config {
        let certificate = self.certificate.clone().unwrap_or_else(|| {
            if !self.dir.join("relay.pem").exists() {
                write_certificate_files(&self.dir);
            }
            Certificate::Files { chain: self.dir.join("relay.pem"), key: self.dir.join("relay.key") }
        });
        Config {
            listen: self.listen.unwrap_or_else(|| "127.0.0.1:0".parse().unwrap()),
            name: NAME.into(),
            certificate,
            suffix: SUFFIX.into(),
            key_file: self.dir.join("key.json"),
            state_file: self.dir.join("state.json"),
            grants: self.grants.iter().map(|(label, code)| Grant { label: label.clone(), code_sha256: hex(&Sha256::digest(code.as_bytes())) }).collect(),
            trusted_hosts: self.trusted.iter().map(encode_key).collect(),
            reserved_labels: Vec::new(),
            dev_trust_every_host: false,
            limits: self.limits.clone(),
            usage: self.usage.clone(),
        }
    }

    pub async fn start(&self) -> Relay {
        Relay::start(self.config().check().unwrap(), self.key.clone()).await.unwrap()
    }
}

/// A host's side of a tunnel, as the deck has it.
pub struct Host {
    pub mux: Mux,
    pub events: mpsc::Receiver<Event>,
    pub registered: Vec<(String, Outcome)>,
}

impl Host {
    /// Connects, registers `labels` (with their codes) and waits for the answer.
    pub async fn connect(at: SocketAddr, relay: &[u8; 32], key: &Keypair, labels: &[(&str, &str)]) -> io::Result<Host> {
        Host::over(wss(at, ws::PATH_TUNNEL).await?, relay, key, labels).await
    }

    /// As [`Host::connect`], over a stream already opened to the relay.
    pub async fn over(stream: DuplexStream, relay: &[u8; 32], key: &Keypair, labels: &[(&str, &str)]) -> io::Result<Host> {
        let (r, w) = timeout(WAIT, host_connect(stream, key, relay)).await??;
        let (mux, mut events) = Mux::start(r, w, Role::Host, mux::Config::default());
        let register = labels.iter().map(|(l, c)| (l.to_string(), c.as_bytes().to_vec())).collect();
        mux.control(Frame::Register(register)).await;
        match timeout(WAIT, events.recv()).await {
            Ok(Some(Event::Control(Frame::Registered(registered)))) => Ok(Host { mux, events, registered }),
            other => Err(io::Error::other(format!("no REGISTERED: {other:?}"))),
        }
    }

    /// Asks (`CHECK`) what registering `labels` would come to; the relay answers and closes.
    pub async fn check(at: SocketAddr, relay: &[u8; 32], key: &Keypair, labels: &[&str]) -> io::Result<(Vec<Outcome>, Mux)> {
        let (r, w) = timeout(WAIT, host_connect(wss(at, ws::PATH_TUNNEL).await?, key, relay)).await??;
        let (mux, mut events) = Mux::start(r, w, Role::Host, mux::Config::default());
        mux.control(Frame::Check(labels.iter().map(|l| l.to_string()).collect())).await;
        match timeout(WAIT, events.recv()).await {
            Ok(Some(Event::Control(Frame::Registered(answered)))) => Ok((answered.into_iter().map(|(_, o)| o).collect(), mux)),
            other => Err(io::Error::other(format!("no answer: {other:?}"))),
        }
    }

    /// Asks (`USAGE_ASK`) what this key's guests moved this month; the relay answers and closes.
    pub async fn usage(at: SocketAddr, relay: &[u8; 32], key: &Keypair) -> io::Result<Usage> {
        let (r, w) = timeout(WAIT, host_connect(wss(at, ws::PATH_TUNNEL).await?, key, relay)).await??;
        let (mux, mut events) = Mux::start(r, w, Role::Host, mux::Config::default());
        mux.control(Frame::UsageAsk).await;
        match timeout(WAIT, events.recv()).await {
            Ok(Some(Event::Control(Frame::Usage(usage)))) => Ok(usage),
            other => Err(io::Error::other(format!("no answer: {other:?}"))),
        }
    }

    pub fn outcome(&self, label: &str) -> Outcome {
        self.registered.iter().find(|(l, _)| l == label).map(|(_, o)| *o).expect("the label was answered")
    }

    pub fn outcomes(&self) -> Vec<Outcome> {
        self.registered.iter().map(|(_, o)| *o).collect()
    }

    /// The next stream the relay opens.
    pub async fn accept(&mut self) -> (Open, DuplexStream) {
        match timeout(WAIT, self.events.recv()).await {
            Ok(Some(Event::Opened(open, stream))) => (open, stream),
            other => panic!("no stream opened: {other:?}"),
        }
    }
}

/// A ClientHello shaped like a browser's, for `name`, in one record (`record` bytes per record
/// when given).
pub fn client_hello(name: Option<&str>, record: usize) -> Vec<u8> {
    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
        out
    }
    let mut exts = Vec::new();
    if let Some(name) = name {
        let mut entry = vec![0u8];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name.as_bytes());
        let mut list = (entry.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&entry);
        exts.extend(ext(0, &list));
    }
    exts.extend(ext(43, &[4, 3, 4, 3, 3]));
    let mut alpn = Vec::new();
    for p in [&b"h2"[..], b"http/1.1", b"acme-tls/1"] {
        alpn.push(p.len() as u8);
        alpn.extend_from_slice(p);
    }
    let mut list = (alpn.len() as u16).to_be_bytes().to_vec();
    list.extend_from_slice(&alpn);
    exts.extend(ext(16, &list));

    let mut body = vec![3, 3];
    body.extend([0x5a; 32]);
    body.push(32);
    body.extend([0xa5; 32]);
    body.extend([0, 4, 0x13, 0x01, 0x13, 0x02]);
    body.extend([1, 0]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    let mut message = vec![1];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    let mut out = Vec::new();
    for chunk in message.chunks(record) {
        out.extend([22, 3, 1]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// Bytes that look like nothing in particular, and differ by position.
pub fn noise_bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u32).wrapping_mul(2_654_435_761).to_be_bytes()[0] ^ seed).collect()
}

//! The relay end to end on loopback: a fake host's tunnel, browsers by server name, share guests by
//! label, the names' rules and the limits that close connections.

mod common;
#[path = "../../acme/tests/der_walk.rs"]
mod der_walk;
#[path = "../../acme/tests/fake_acme.rs"]
#[allow(dead_code, clippy::result_large_err)]
mod fake_acme;

use std::time::{Duration, Instant};

use ari_relay::serve::{goaway, UNRECOGNIZED_NAME};
use ari_relay_proto::frame::{Entrance, Frame, Outcome};
use ari_relay_proto::mux::Event;
use ari_relay::config::{encode_key, Certificate, HostUsage};
use ari_relay_proto::noise::{self, guest_join, join_status, Keypair};
use ari_relay_proto::ws;
use common::*;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use p256::ecdsa::SigningKey;

/// Reads until the other side closes (an error after some bytes counts as a close).
async fn read_to_close<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match timeout(WAIT, stream.read(&mut buf)).await.expect("closed in time") {
            Ok(0) | Err(_) => return out,
            Ok(n) => out.extend_from_slice(&buf[..n]),
        }
    }
}

#[tokio::test]
async fn a_browser_reaches_the_host_by_server_name_and_bytes_pass_unchanged() {
    let host_key = Keypair::generate();
    let setup = Setup::new("web").trust(&host_key);
    let relay = setup.start().await;
    let mut host = Host::connect(relay.local_addr(), &relay.public_key(), &host_key, &[("crm", "")]).await.unwrap();
    assert_eq!(host.outcomes(), vec![Outcome::Ok]);

    let mut browser = TcpStream::connect(relay.local_addr()).await.unwrap();
    // The hello in three records, then what a client sends after it (here: arbitrary bytes).
    let hello = client_hello(Some("CRM.Deck.Example.com."), 60);
    let after = noise_bytes(70_000, 1);
    let mut sent = hello.clone();
    sent.extend_from_slice(&after);
    // Written in pieces that cut through the records.
    for piece in sent.chunks(17).take(10) {
        browser.write_all(piece).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    browser.write_all(&sent[170.min(sent.len())..]).await.unwrap();

    let (open, mut at_host) = host.accept().await;
    assert_eq!(open.entrance, Entrance::Web);
    assert_eq!(open.label, "crm");
    assert_eq!(open.peer, browser.local_addr().unwrap());
    assert_eq!(open.app_ref, None);
    let mut got = vec![0u8; sent.len()];
    timeout(WAIT, at_host.read_exact(&mut got)).await.unwrap().unwrap();
    assert_eq!(got, sent, "the hello first, then every byte, unchanged");

    let reply = noise_bytes(300_000, 2);
    let to_send = reply.clone();
    let writer = tokio::spawn(async move {
        at_host.write_all(&to_send).await.unwrap();
        at_host.shutdown().await.unwrap();
        at_host
    });
    let back = read_to_close(&mut browser).await;
    assert_eq!(back.len(), reply.len());
    assert!(back == reply, "the host's bytes, unchanged");
    let _ = writer.await;
    relay.shutdown().await;
}

#[tokio::test]
async fn a_name_without_a_tunnel_gets_unrecognized_name_and_a_close() {
    let host_key = Keypair::generate();
    let setup = Setup::new("alert").trust(&host_key);
    let relay = setup.start().await;
    let _host = Host::connect(relay.local_addr(), &relay.public_key(), &host_key, &[("crm", "")]).await.unwrap();
    for name in [Some("nobody.deck.example.com"), Some("crm.other.example.com"), Some("a.crm.deck.example.com"), Some("192.0.2.1"), None] {
        let mut browser = TcpStream::connect(relay.local_addr()).await.unwrap();
        browser.write_all(&client_hello(name, 16 * 1024)).await.unwrap();
        assert_eq!(read_to_close(&mut browser).await, UNRECOGNIZED_NAME, "{name:?}");
    }
    relay.shutdown().await;
}

#[tokio::test]
async fn names_need_the_operators_leave_and_stay_with_the_first_key() {
    let (a, b, trusted) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
    let setup = Setup::new("names").grant("crm", "the-code").trust(&trusted);
    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());

    let h = Host::connect(at, &key, &a, &[("crm", ""), ("crm2", "the-code"), ("crm", "x")]).await.unwrap();
    assert_eq!(h.outcomes(), vec![Outcome::NotAllowed, Outcome::NotAllowed, Outcome::Malformed]);
    let h = Host::connect(at, &key, &a, &[("crm", "wrong")]).await.unwrap();
    assert_eq!(h.outcome("crm"), Outcome::BadCode);
    // Refused tunnels are let go.
    timeout(WAIT, h.mux.closed()).await.expect("a tunnel with no label is closed");

    let first = Host::connect(at, &key, &a, &[("crm", "the-code")]).await.unwrap();
    assert_eq!(first.outcome("crm"), Outcome::Ok);
    let other = Host::connect(at, &key, &b, &[("crm", "the-code")]).await.unwrap();
    assert_eq!(other.outcome("crm"), Outcome::Taken, "another key, even with the code");
    let t = Host::connect(at, &key, &trusted, &[("crm", ""), ("office", "")]).await.unwrap();
    assert_eq!(t.outcomes(), vec![Outcome::Taken, Outcome::Ok], "trust claims only what no key holds");
    relay.shutdown().await;
}

#[tokio::test]
async fn a_check_says_what_a_register_would_come_to_and_binds_nothing() {
    let (a, b, trusted) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
    let setup = Setup::new("check").grant("crm", "the-code").trust(&trusted);
    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());

    let (said, mux) = Host::check(at, &key, &trusted, &["crm", "office"]).await.unwrap();
    assert_eq!(said, vec![Outcome::Free, Outcome::Free]);
    timeout(WAIT, mux.closed()).await.expect("the relay closes a check after its answer");
    let (said, _) = Host::check(at, &key, &a, &["crm"]).await.unwrap();
    assert_eq!(said, vec![Outcome::NotAllowed], "free, but this key needs the operator's code");

    // Nothing was bound by the checks: the first REGISTER still takes it.
    let first = Host::connect(at, &key, &a, &[("crm", "the-code")]).await.unwrap();
    assert_eq!(first.outcome("crm"), Outcome::Ok);
    let (said, _) = Host::check(at, &key, &a, &["crm"]).await.unwrap();
    assert_eq!(said, vec![Outcome::Ok], "this key's already");
    let (said, _) = Host::check(at, &key, &trusted, &["crm", "office"]).await.unwrap();
    assert_eq!(said, vec![Outcome::Taken, Outcome::Free], "taken, by whom not said");
    let (said, _) = Host::check(at, &key, &b, &["crm"]).await.unwrap();
    assert_eq!(said, vec![Outcome::Taken]);
    // The live tunnel was not disturbed by the checks.
    assert!(first.mux.why().is_none());
    relay.shutdown().await;
}

#[tokio::test]
async fn a_binding_survives_a_restart() {
    let (a, b) = (Keypair::generate(), Keypair::generate());
    let setup = Setup::new("restart").grant("crm", "the-code");
    let relay = setup.start().await;
    let h = Host::connect(relay.local_addr(), &relay.public_key(), &a, &[("crm", "the-code")]).await.unwrap();
    assert_eq!(h.outcome("crm"), Outcome::Ok);
    relay.shutdown().await;
    timeout(WAIT, h.mux.closed()).await.expect("the tunnel ends with the relay");

    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());
    assert_eq!(Host::connect(at, &key, &b, &[("crm", "the-code")]).await.unwrap().outcome("crm"), Outcome::Taken);
    assert_eq!(Host::connect(at, &key, &a, &[("crm", "")]).await.unwrap().outcome("crm"), Outcome::Ok, "the same key, without the code");
    relay.shutdown().await;
}

#[tokio::test]
async fn the_same_key_reconnecting_replaces_its_old_tunnel() {
    let host_key = Keypair::generate();
    let setup = Setup::new("reconnect").trust(&host_key);
    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());
    let mut old = Host::connect(at, &key, &host_key, &[("crm", "")]).await.unwrap();
    let mut new = Host::connect(at, &key, &host_key, &[("crm", "")]).await.unwrap();
    assert_eq!(new.outcome("crm"), Outcome::Ok);

    let told = timeout(WAIT, old.events.recv()).await.expect("the old tunnel hears or ends");
    assert!(matches!(told, Some(Event::Control(Frame::GoAway(goaway::REPLACED)))), "{told:?}");
    timeout(WAIT, old.mux.closed()).await.expect("the old tunnel is closed");

    let mut browser = TcpStream::connect(at).await.unwrap();
    browser.write_all(&client_hello(Some("crm.deck.example.com"), 16 * 1024)).await.unwrap();
    let (open, _stream) = new.accept().await;
    assert_eq!(open.label, "crm");
    relay.shutdown().await;
}

#[tokio::test]
async fn a_share_guest_reaches_the_app_by_label_and_bytes_pass_both_ways() {
    let host_key = Keypair::generate();
    let setup = Setup::new("share").trust(&host_key);
    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());
    let mut host = Host::connect(at, &key, &host_key, &[("office", "")]).await.unwrap();

    let (guest, guest_addr) = wss_from(at, ws::PATH_JOIN).await.unwrap();
    let (status, (gr, gw)) = guest_join(guest, &key, "office", &[7; 16]).await.unwrap();
    assert_eq!(status, join_status::OK);
    let mut inner = noise::duplex(gr, gw);
    let (open, mut at_host) = host.accept().await;
    assert_eq!(open.entrance, Entrance::Share);
    assert_eq!(open.label, "office");
    assert_eq!(open.app_ref, Some([7; 16]));
    assert_eq!(open.peer, guest_addr);

    let up = noise_bytes(50_000, 3);
    inner.write_all(&up).await.unwrap();
    let mut got = vec![0u8; up.len()];
    timeout(WAIT, at_host.read_exact(&mut got)).await.unwrap().unwrap();
    assert_eq!(got, up);
    let down = noise_bytes(80_000, 4);
    at_host.write_all(&down).await.unwrap();
    let mut got = vec![0u8; down.len()];
    timeout(WAIT, inner.read_exact(&mut got)).await.unwrap().unwrap();
    assert_eq!(got, down);

    let nobody = wss(at, ws::PATH_JOIN).await.unwrap();
    let (status, _) = guest_join(nobody, &key, "nobody", &[7; 16]).await.unwrap();
    assert_eq!(status, join_status::NO_HOST);
    relay.shutdown().await;
}

/// A share guest that joins `label`, and the host's end of it.
async fn joined(at: std::net::SocketAddr, key: &[u8; 32], host: &mut Host, label: &str) -> (impl AsyncReadExt + AsyncWriteExt + Unpin, tokio::io::DuplexStream) {
    let (status, (gr, gw)) = guest_join(wss(at, ws::PATH_JOIN).await.unwrap(), key, label, &[7; 16]).await.unwrap();
    assert_eq!(status, join_status::OK, "{label}");
    let (_, at_host) = host.accept().await;
    (noise::duplex(gr, gw), at_host)
}

async fn join_status_of(at: std::net::SocketAddr, key: &[u8; 32], label: &str) -> u8 {
    guest_join(wss(at, ws::PATH_JOIN).await.unwrap(), key, label, &[7; 16]).await.unwrap().0
}

#[tokio::test]
async fn a_host_over_its_monthly_cap_takes_no_new_guest_is_told_and_the_count_survives_a_restart() {
    let (host_key, free_key) = (Keypair::generate(), Keypair::generate());
    let mut setup = Setup::new("cap").trust(&host_key).trust(&free_key);
    setup.usage.monthly_cap_gb = 0.0001; // 100 000 bytes
    setup.usage.hosts.insert(encode_key(&free_key.public), HostUsage { monthly_cap_gb: Some(0.0), names: None });
    setup.limits.usage_flush_ms = 200;
    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());
    let mut host = Host::connect(at, &key, &host_key, &[("office", ""), ("crm", "")]).await.unwrap();
    let told = Host::usage(at, &key, &host_key).await.unwrap();
    assert_eq!((told.used, told.cap), (0, 100_000));
    assert!(told.resets_at > ari_relay::log::unix_now());

    // A guest moves more than the cap, both names counting toward the one key's month.
    let (mut inner, mut at_host) = joined(at, &key, &mut host, "office").await;
    let down = noise_bytes(120_000, 5);
    at_host.write_all(&down).await.unwrap();
    let mut got = vec![0u8; down.len()];
    timeout(WAIT, inner.read_exact(&mut got)).await.unwrap().unwrap();
    // Over: a new share guest is told why; a browser for the key's other name gets an alert.
    assert_eq!(join_status_of(at, &key, "office").await, join_status::QUOTA);
    let mut browser = TcpStream::connect(at).await.unwrap();
    browser.write_all(&client_hello(Some("crm.deck.example.com"), 4096)).await.unwrap();
    assert_eq!(read_to_close(&mut browser).await, ari_relay::serve::ACCESS_DENIED);
    // The guest already in stays.
    at_host.write_all(b"still here").await.unwrap();
    let mut got = [0u8; 10];
    timeout(WAIT, inner.read_exact(&mut got)).await.unwrap().unwrap();
    assert_eq!(&got, b"still here");
    let told = Host::usage(at, &key, &host_key).await.unwrap();
    assert!(told.used > 120_000 && told.used >= told.cap, "{told:?}");
    // A key with no cap of its own is not held back.
    let mut free = Host::connect(at, &key, &free_key, &[("free", "")]).await.unwrap();
    let (mut inner2, mut at_free) = joined(at, &key, &mut free, "free").await;
    at_free.write_all(&noise_bytes(150_000, 6)).await.unwrap();
    let mut got = vec![0u8; 150_000];
    timeout(WAIT, inner2.read_exact(&mut got)).await.unwrap().unwrap();
    assert_eq!(join_status_of(at, &key, "free").await, join_status::OK);
    assert_eq!(Host::usage(at, &key, &free_key).await.unwrap().cap, 0, "no cap");
    drop((inner, at_host, inner2, at_free));
    relay.shutdown().await;

    // Kept across a restart (flushed when the relay stopped).
    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());
    let _host = Host::connect(at, &key, &host_key, &[("office", "")]).await.unwrap();
    assert_eq!(join_status_of(at, &key, "office").await, join_status::QUOTA);
    assert!(Host::usage(at, &key, &host_key).await.unwrap().used > 120_000);
    relay.shutdown().await;
    let file = ari_relay::usage::read(&setup.dir.join("usage.json")).unwrap();
    let text = serde_json::to_string(&file).unwrap();
    assert!(text.contains(&encode_key(&host_key.public)) && text.contains("\"office\""), "by key and name");
    assert!(!text.contains("127.0.0.1"), "no guest address is kept");

    // The operator raises the cap: guests come again.
    setup.usage.monthly_cap_gb = 1.0;
    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());
    let mut host = Host::connect(at, &key, &host_key, &[("office", "")]).await.unwrap();
    let _ = joined(at, &key, &mut host, "office").await;
    relay.shutdown().await;
}

#[tokio::test]
async fn one_key_holds_only_so_many_names() {
    let host_key = Keypair::generate();
    let mut setup = Setup::new("names-per-host").trust(&host_key);
    setup.usage.names_per_host = 2;
    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());
    let h = Host::connect(at, &key, &host_key, &[("a", ""), ("b", ""), ("c", "")]).await.unwrap();
    assert_eq!(h.outcomes(), vec![Outcome::Ok, Outcome::Ok, Outcome::TooMany]);
    let (said, _) = Host::check(at, &key, &host_key, &["a", "c"]).await.unwrap();
    assert_eq!(said, vec![Outcome::Ok, Outcome::TooMany], "a CHECK says so too");
    // Its own names again: fine.
    let again = Host::connect(at, &key, &host_key, &[("a", ""), ("b", "")]).await.unwrap();
    assert_eq!(again.outcomes(), vec![Outcome::Ok, Outcome::Ok]);
    relay.shutdown().await;
}

#[tokio::test]
async fn too_many_unrouted_connections_from_one_address_are_closed_at_once() {
    let mut setup = Setup::new("pending");
    setup.limits.pending_per_ip = 16;
    let relay = setup.start().await;
    let mut idle = Vec::new();
    for _ in 0..16 {
        idle.push(TcpStream::connect(relay.local_addr()).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut over = TcpStream::connect(relay.local_addr()).await.unwrap();
    let started = Instant::now();
    assert!(read_to_close(&mut over).await.is_empty());
    assert!(started.elapsed() < Duration::from_secs(2), "closed promptly");
    // The first sixteen still wait for their first byte.
    let mut buf = [0u8; 1];
    for stream in &idle {
        assert_eq!(stream.try_read(&mut buf).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }
    // One of them going frees a place.
    drop(idle.pop());
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut again = TcpStream::connect(relay.local_addr()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(again.try_read(&mut buf).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    again.shutdown().await.unwrap();
    relay.shutdown().await;
}

#[tokio::test]
async fn a_slow_hello_or_no_first_byte_is_closed_after_the_timeout() {
    let mut setup = Setup::new("slow");
    setup.limits.handshake_ms = 300;
    let relay = setup.start().await;
    for first in [Some(0x16u8), None] {
        let mut stream = TcpStream::connect(relay.local_addr()).await.unwrap();
        if let Some(b) = first {
            stream.write_all(&[b]).await.unwrap();
        }
        let started = Instant::now();
        assert!(read_to_close(&mut stream).await.is_empty());
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(2), "{first:?}: {took:?}");
    }
    // Anything else is closed at once.
    let mut stream = TcpStream::connect(relay.local_addr()).await.unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let started = Instant::now();
    assert!(read_to_close(&mut stream).await.is_empty());
    assert!(started.elapsed() < Duration::from_millis(250));
    relay.shutdown().await;
}

#[tokio::test]
async fn an_idle_guest_stream_is_closed() {
    let host_key = Keypair::generate();
    let mut setup = Setup::new("idle").trust(&host_key);
    setup.limits.idle_ms = 300;
    let relay = setup.start().await;
    let mut host = Host::connect(relay.local_addr(), &relay.public_key(), &host_key, &[("crm", "")]).await.unwrap();
    let mut browser = TcpStream::connect(relay.local_addr()).await.unwrap();
    let hello = client_hello(Some("crm.deck.example.com"), 16 * 1024);
    browser.write_all(&hello).await.unwrap();
    let (_, mut at_host) = host.accept().await;
    let mut got = vec![0u8; hello.len()];
    at_host.read_exact(&mut got).await.unwrap();
    let started = Instant::now();
    assert!(read_to_close(&mut browser).await.is_empty());
    assert!(started.elapsed() < Duration::from_secs(2));
    let mut rest = Vec::new();
    timeout(WAIT, at_host.read_to_end(&mut rest)).await.expect("the host's stream ends too").unwrap();
    relay.shutdown().await;
}

#[tokio::test]
async fn tunnel_attempts_and_labels_per_tunnel_are_limited() {
    let host_key = Keypair::generate();
    let mut setup = Setup::new("rate").trust(&host_key);
    setup.limits.registrations_per_minute = 2;
    setup.limits.labels_per_tunnel = 2;
    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());
    let h = Host::connect(at, &key, &host_key, &[("a", ""), ("b", ""), ("c", "")]).await.unwrap();
    assert_eq!(h.outcomes(), vec![Outcome::Ok, Outcome::Ok, Outcome::Limit]);
    let _h2 = Host::connect(at, &key, &host_key, &[("a", "")]).await.unwrap();
    assert!(Host::connect(at, &key, &host_key, &[("a", "")]).await.is_err(), "a third attempt in the minute is closed unanswered");
    relay.shutdown().await;
}

/// Writes an upgrade by hand over TLS to the own name and returns the answer's head.
async fn upgrade_by_hand<S: AsyncRead + tokio::io::AsyncWrite + Unpin>(stream: &mut S, request: &str) -> String {
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match timeout(WAIT, stream.read(&mut byte)).await.unwrap() {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&head).into_owned()
}

fn request(path: &str, host: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: {}\r\n{extra}\r\n", ws::PROTOCOL)
}

#[tokio::test]
async fn the_own_name_takes_a_websocket_on_its_two_paths_and_nothing_else() {
    let host_key = Keypair::generate();
    let relay = Setup::new("own").trust(&host_key).start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());

    // The proper ways in.
    let mut host = Host::connect(at, &key, &host_key, &[("crm", "")]).await.unwrap();
    assert_eq!(host.outcome("crm"), Outcome::Ok);
    let (status, _) = guest_join(wss(at, ws::PATH_JOIN).await.unwrap(), &key, "crm", &[1; 16]).await.unwrap();
    assert_eq!(status, join_status::OK);
    assert_eq!(host.accept().await.0.label, "crm");

    // Upgrades the relay refuses, each with its status and nothing after.
    for (req, status) in [
        (request("/", NAME, ""), "404"),
        (request("/v1/other", NAME, ""), "404"),
        (request(ws::PATH_JOIN, "crm.deck.example.com", ""), "403"),
        (request(ws::PATH_JOIN, NAME, "Origin: https://evil.example\r\n"), "403"),
        (request(ws::PATH_JOIN, NAME, "Sec-WebSocket-Extensions: permessage-deflate\r\n").replace("Version: 13", "Version: 8"), "426"),
        (format!("GET {} HTTP/1.1\r\nHost: {NAME}\r\n\r\n", ws::PATH_JOIN), "400"),
        (format!("GET {} HTTP/1.1\r\nHost: {NAME}\r\nX: {}\r\n\r\n", ws::PATH_JOIN, "a".repeat(ws::HEAD_MAX)), "431"),
    ] {
        let mut tls = own_tls(at).await.unwrap();
        let answer = upgrade_by_hand(&mut tls, &req).await;
        assert!(answer.starts_with(&format!("HTTP/1.1 {status} ")), "{req:.60}: {answer}");
        assert!(read_to_close(&mut tls).await.is_empty());
    }

    // The preamble inside must be the path's: a join on the tunnel path, a tunnel on the join path.
    assert!(guest_join(wss(at, ws::PATH_TUNNEL).await.unwrap(), &key, "crm", &[1; 16]).await.is_err());
    assert!(Host::over(wss(at, ws::PATH_JOIN).await.unwrap(), &key, &host_key, &[("crm", "")]).await.is_err());

    // The old raw ways in are gone: a preamble straight on TCP is closed at once.
    for preamble in [noise::PREAMBLE_HOST, noise::PREAMBLE_JOIN] {
        let mut raw = TcpStream::connect(at).await.unwrap();
        raw.write_all(preamble).await.unwrap();
        assert!(read_to_close(&mut raw).await.is_empty());
    }
    // A TLS client trusting another CA does not get through (and the relay holds no other name).
    let stranger = SigningKey::random(&mut rand_core::OsRng);
    let other_ca = ari_acme::self_signed_der(NAME, &stranger, 1);
    assert!(tls_to(at, NAME, &other_ca).await.is_err());
    // The own name's TLS agrees on the hybrid post-quantum key exchange with a client that offers it
    // (the deck's own client does, first).
    let tls = own_tls(at).await.unwrap();
    let (_, session) = tls.get_ref();
    assert_eq!(session.negotiated_key_exchange_group().map(|g| g.name()), Some(rustls::NamedGroup::X25519MLKEM768));
    assert_eq!(session.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_3));
    relay.shutdown().await;
}

#[tokio::test]
async fn frames_against_the_rules_end_the_websocket_with_a_close() {
    let relay = Setup::new("frames").start().await;
    let at = relay.local_addr();
    // One frame each: too large, text, unmasked.
    let mut large = vec![0x82, 0xff];
    large.extend_from_slice(&(1u64 << 20).to_be_bytes());
    large.extend_from_slice(&[0; 4]);
    for (frame, code) in [(large, 1009u16), (vec![0x81, 0x81, 0, 0, 0, 0, b'x'], 1003), (vec![0x82, 0x01, b'x'], 1002)] {
        let mut tls = own_tls(at).await.unwrap();
        let answer = upgrade_by_hand(&mut tls, &request(ws::PATH_JOIN, NAME, "")).await;
        assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");
        assert!(!answer.to_ascii_lowercase().contains("extensions"), "no extension is taken: {answer}");
        tls.write_all(&frame).await.unwrap();
        let rest = read_to_close(&mut tls).await;
        let close = [0x88, 0x02, (code >> 8) as u8, code as u8];
        assert!(rest.windows(4).any(|w| w == close), "{code}: {rest:?}");
    }
    relay.shutdown().await;
}

#[tokio::test]
async fn the_own_names_label_under_the_suffix_is_nobodys() {
    let host_key = Keypair::generate();
    let own = format!("relay.{SUFFIX}");
    let setup = Setup::new("reserved").trust(&host_key);
    let cert_key = SigningKey::random(&mut rand_core::OsRng);
    let der = ari_acme::self_signed_der(&own, &cert_key, 30);
    write_certificate_files(&setup.dir);
    // The files for the other name, in the operator's format.
    {
        use base64::Engine;
        use std::io::Write;
        let pem = |label: &str, der: &[u8]| format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", base64::engine::general_purpose::STANDARD.encode(der));
        std::fs::write(setup.dir.join("own.pem"), pem("CERTIFICATE", &der)).unwrap();
        ari_relay::config::create_private(&setup.dir.join("own.key")).unwrap().write_all(pem("EC PRIVATE KEY", &ari_acme::key_der(&cert_key)).as_bytes()).unwrap();
    }
    let mut config = setup.config();
    config.name = own.clone();
    config.certificate = Certificate::Files { chain: setup.dir.join("own.pem"), key: setup.dir.join("own.key") };
    // A label the operator keeps for its own site goes the same way.
    config.reserved_labels = vec!["WWW".into()];
    let relay = ari_relay::Relay::start(config.check().unwrap(), setup.key.clone()).await.unwrap();
    let tls = tls_to(relay.local_addr(), &own, &der).await.unwrap();
    let stream = ws::connect(tls, &own, ws::PATH_TUNNEL).await.unwrap();
    let host = Host::over(stream, &relay.public_key(), &host_key, &[("relay", ""), ("www", ""), ("crm", "")]).await.unwrap();
    assert_eq!(host.outcomes(), vec![Outcome::NotAllowed, Outcome::NotAllowed, Outcome::Ok]);
    relay.shutdown().await;
}

#[tokio::test]
async fn the_own_certificate_comes_by_acme_and_is_kept_owner_only() {
    // The relay's port first: the fake CA validates there.
    let at = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let acme = fake_acme::FakeAcme::start(at).await;
    let mut setup = Setup::new("acme");
    setup.listen = Some(at);
    let dir = setup.dir.join("acme");
    setup.certificate = Some(Certificate::Acme { directory: acme.directory().to_string(), contact: None, dir: dir.clone(), ca: None });
    let relay = setup.start().await;
    let mut ready = relay.certificate_ready();
    timeout(Duration::from_secs(20), ready.wait_for(|r| *r)).await.expect("issued in time").unwrap();
    assert_eq!(acme.hooks.validations.load(std::sync::atomic::Ordering::SeqCst), 1);

    // A guest trusting the fake CA reaches the relay.
    let key = relay.public_key();
    let tls = tls_to(at, NAME, &acme.ca_der).await.unwrap();
    let (status, _) = guest_join(ws::connect(tls, NAME, ws::PATH_JOIN).await.unwrap(), &key, "nobody", &[1; 16]).await.unwrap();
    assert_eq!(status, join_status::NO_HOST);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for file in ["account.key", "certificate.key", "certificate.pem"] {
            let mode = std::fs::metadata(dir.join(file)).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{file}: {mode:o}");
        }
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o077, 0);
    }
    relay.shutdown().await;

    // Started again, it serves the kept certificate at once and asks the CA nothing.
    let relay = setup.start().await;
    assert!(*relay.certificate_ready().borrow());
    let tls = tls_to(at, NAME, &acme.ca_der).await.unwrap();
    assert!(ws::connect(tls, NAME, ws::PATH_JOIN).await.is_ok());
    assert_eq!(acme.hooks.validations.load(std::sync::atomic::Ordering::SeqCst), 1);
    relay.shutdown().await;
}

#[tokio::test]
async fn a_second_register_or_a_goaway_ends_the_tunnel_and_its_routes() {
    let host_key = Keypair::generate();
    let setup = Setup::new("second").trust(&host_key);
    let relay = setup.start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());

    let mut host = Host::connect(at, &key, &host_key, &[("crm", "")]).await.unwrap();
    host.mux.control(Frame::Register(vec![("other".into(), vec![])])).await;
    let told = timeout(WAIT, host.events.recv()).await.expect("the relay answers");
    assert!(matches!(told, Some(Event::Control(Frame::GoAway(goaway::PROTOCOL)))), "{told:?}");
    timeout(WAIT, host.mux.closed()).await.expect("and closes the tunnel");

    let host = Host::connect(at, &key, &host_key, &[("crm", "")]).await.unwrap();
    assert_eq!(relay.tunnels(), 1);
    host.mux.control(Frame::GoAway(0)).await;
    timeout(WAIT, host.mux.closed()).await.expect("a host's GOAWAY ends the tunnel");
    let mut browser = TcpStream::connect(at).await.unwrap();
    browser.write_all(&client_hello(Some("crm.deck.example.com"), 16 * 1024)).await.unwrap();
    assert_eq!(read_to_close(&mut browser).await, UNRECOGNIZED_NAME, "its label is gone with it");
    assert_eq!(relay.tunnels(), 0);
    relay.shutdown().await;
}

#[tokio::test]
async fn a_tunnel_told_goaway_at_shutdown_is_not_taken_back_by_the_stopping_relay() {
    let host_key = Keypair::generate();
    let relay = Setup::new("stopping").trust(&host_key).start().await;
    let (at, key) = (relay.local_addr(), relay.public_key());
    let mut host = Host::connect(at, &key, &host_key, &[("crm", "")]).await.unwrap();
    let stopping = tokio::spawn(relay.shutdown());
    match timeout(WAIT, host.events.recv()).await.unwrap() {
        Some(Event::Control(Frame::GoAway(goaway::SHUTDOWN))) => {}
        other => panic!("no GOAWAY: {other:?}"),
    }
    // Straight back, as the deck's tunnel does: the relay going away does not take it.
    assert!(Host::connect(at, &key, &host_key, &[("crm", "")]).await.is_err());
    stopping.await.unwrap();
}

/// A relay that is running (the local Docker trial, `dev/up.sh`), not one of these tests':
/// a new host key with no code is refused. `LIVE_RELAY=<host>:<port>#<key>` (`ARIDECK_RELAY` in `dev/.local/app.env`),
/// `LIVE_RELAY_CONNECT=<ip>:<port>`, `LIVE_RELAY_CA=<root PEM>`.
#[tokio::test]
#[ignore = "needs a running relay: dev/up.sh lan"]
async fn a_live_relay_refuses_a_key_it_does_not_trust() {
    use base64::Engine;
    let relay = std::env::var("LIVE_RELAY").expect("LIVE_RELAY");
    let (address, key) = relay.split_once('#').unwrap();
    let name = address.rsplit_once(':').unwrap().0;
    let key: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(key).unwrap().try_into().unwrap();
    let at: std::net::SocketAddr = std::env::var("LIVE_RELAY_CONNECT").expect("LIVE_RELAY_CONNECT").parse().unwrap();
    let pem = std::fs::read_to_string(std::env::var("LIVE_RELAY_CA").expect("LIVE_RELAY_CA")).unwrap();
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let ca = base64::engine::general_purpose::STANDARD.decode(body).unwrap();
    let tls = tls_to(at, name, &ca).await.unwrap();
    let stream = timeout(WAIT, ws::connect(tls, name, ws::PATH_TUNNEL)).await.unwrap().unwrap();
    let host = Host::over(stream, &key, &Keypair::generate(), &[("live-probe", "")]).await.unwrap();
    assert_eq!(host.outcome("live-probe"), Outcome::NotAllowed);
    println!("{at}: a new key without a code is refused (relay_not_allowed)");
}

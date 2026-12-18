//! `keep_renewed` against the fake CA, with certificates that live for seconds: it renews by itself
//! at the right point, follows the CA's ARI window, retries after failures with a growing pause,
//! and replaces an expired certificate at once — all in one task that is never restarted.

mod der_walk;
#[allow(dead_code)] // Each test uses part of the fake.
mod fake_acme;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use ari_acme::{cert_id, key_der, keep_renewed, obtain, resolver_alpn_is_acme, validity, Basis, Challenges, Directory, Event, Timing, ACME_TLS_ALPN};
use p256::ecdsa::SigningKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use fake_acme::FakeAcme;

const NAME: &str = "deck.example.test";

#[derive(Debug)]
struct ChallengeResolver(Arc<Challenges>);

impl ResolvesServerCert for ChallengeResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !resolver_alpn_is_acme(hello.alpn()) {
            return None;
        }
        let (cert, key) = self.0.get(hello.server_name()?)?;
        let key = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(key_der(&key)));
        let key = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&key).ok()?;
        Some(Arc::new(CertifiedKey::new(vec![CertificateDer::from(cert)], key)))
    }
}

async fn acceptor(challenges: Arc<Challenges>) -> SocketAddr {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(ChallengeResolver(challenges)));
    config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    addr
}

struct Setup {
    fake: FakeAcme,
    challenges: Arc<Challenges>,
    client: reqwest::Client,
    account: SigningKey,
    cert_key: SigningKey,
}

async fn setup() -> Setup {
    let challenges = Challenges::new();
    let fake = FakeAcme::start(acceptor(challenges.clone()).await).await;
    // The provider the app and the relay install: aws-lc-rs, post-quantum key exchange first.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    Setup { fake, challenges, client, account: key(), cert_key: key() }
}

fn key() -> SigningKey {
    SigningKey::random(&mut rand_core::OsRng)
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// Seconds-scale timing: the same code, shorter pauses.
fn quick() -> Timing {
    Timing {
        slice: Duration::from_millis(200),
        retry_first: Duration::from_secs(1),
        retry_max: Duration::from_secs(4),
        rate_limited: Duration::from_secs(4),
        ari_recheck: Duration::from_secs(30),
        ari_recheck_min: Duration::from_millis(500),
        issue_within: Duration::from_secs(20),
    }
}

/// Starts the keeper as its own task; its events come out of the receiver, each with the time.
fn keep(setup: &Setup, leaf: Option<Vec<u8>>) -> (mpsc::UnboundedReceiver<(i64, Event)>, tokio::task::JoinHandle<()>) {
    let (send, receive) = mpsc::unbounded_channel();
    let task = tokio::spawn(keep_renewed(
        setup.client.clone(),
        Directory(setup.fake.directory()),
        setup.account.clone(),
        None,
        NAME.to_string(),
        setup.cert_key.clone(),
        setup.challenges.clone(),
        leaf,
        quick(),
        move |event| {
            let _ = send.send((now(), event));
        },
    ));
    (receive, task)
}

async fn next(events: &mut mpsc::UnboundedReceiver<(i64, Event)>, within: u64) -> (i64, Event) {
    tokio::time::timeout(Duration::from_secs(within), events.recv()).await.expect("an event in time").expect("the keeper is running")
}

/// Waits for the next certificate, skipping the other events.
async fn issued(events: &mut mpsc::UnboundedReceiver<(i64, Event)>, within: u64) -> (i64, Vec<u8>) {
    let until = tokio::time::Instant::now() + Duration::from_secs(within);
    loop {
        let left = until.saturating_duration_since(tokio::time::Instant::now()).as_secs().max(1);
        if let (at, Event::Issued(issued)) = next(events, left).await {
            return (at, issued.chain_der[0].clone());
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_short_certificate_is_renewed_by_itself_at_two_thirds() {
    let setup = setup().await;
    setup.fake.hooks.lifetime_secs.store(9, Ordering::SeqCst);
    let (mut events, task) = keep(&setup, None);
    // No certificate: asked for at once.
    assert!(matches!(next(&mut events, 5).await.1, Event::Asking));
    let (_, first) = issued(&mut events, 20).await;
    let (not_before, not_after) = validity(&first).unwrap();
    assert_eq!(not_after - not_before, 9);
    // Then scheduled by the lifetime (no ARI here), about two-thirds in.
    match next(&mut events, 5).await.1 {
        Event::Scheduled { at, basis: Basis::Lifetime, not_after: Some(end) } => {
            assert_eq!(end, not_after);
            assert!((not_before + 5..=not_before + 7).contains(&at), "renews at {} s of 9", at - not_before);
        }
        other => panic!("{other:?}"),
    }
    let (at, second) = issued(&mut events, 20).await;
    assert!(at >= not_before + 5 && at < not_after, "renewed {} s in, before the first one ended", at - not_before);
    assert_ne!(first, second);
    // The renewal named what it replaces (RFC 9773 §5), and it went on by itself again.
    assert_eq!(setup.fake.hooks.replaces.lock().unwrap().as_slice(), &[cert_id(&first).unwrap()]);
    let (_, third) = issued(&mut events, 20).await;
    assert_ne!(second, third);
    assert!(!task.is_finished());
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_cas_renewal_window_is_followed() {
    let setup = setup().await;
    setup.fake.hooks.ari.store(true, Ordering::SeqCst);
    // A 90-day certificate: by the lifetime alone it would wait about two months.
    let first = obtain(&setup.client, &Directory(setup.fake.directory()), &setup.account, None, NAME, &setup.cert_key, &setup.challenges, Duration::from_secs(20))
        .await
        .unwrap()
        .chain_der[0]
        .clone();
    let start = now() + 2;
    *setup.fake.hooks.ari_window.lock().unwrap() = Some((start, start + 2));
    let (mut events, task) = keep(&setup, Some(first.clone()));
    match next(&mut events, 5).await.1 {
        Event::Scheduled { at, basis: Basis::Ari, .. } => assert!((start..=start + 2).contains(&at), "{} vs window {start}", at),
        other => panic!("{other:?}"),
    }
    let (at, second) = issued(&mut events, 20).await;
    assert!((start..=start + 3).contains(&at), "renewed at {at}, window {start}..{}", start + 2);
    assert_ne!(first, second);
    assert!(setup.fake.hooks.ari_asked.load(Ordering::SeqCst) >= 1);
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failure_is_retried_with_a_growing_pause_then_recovers() {
    let setup = setup().await;
    setup.fake.hooks.fail_orders.store(2, Ordering::SeqCst);
    let (mut events, task) = keep(&setup, None);
    let mut pauses = Vec::new();
    loop {
        match next(&mut events, 15).await {
            (_, Event::Asking) => {}
            (at, Event::Failed { failures, retry_at, error, .. }) => {
                assert_eq!(failures as usize, pauses.len() + 1);
                assert_eq!(error.code(), "rejected");
                pauses.push(retry_at - at);
            }
            (_, Event::Issued(_)) => break,
            (_, other) => panic!("{other:?}"),
        }
    }
    // 1 s, then 2 s (to the second).
    assert_eq!(pauses.len(), 2);
    assert!((1..=2).contains(&pauses[0]) && (2..=3).contains(&pauses[1]), "{pauses:?}");
    assert_eq!(setup.fake.hooks.issued.load(Ordering::SeqCst), 1);
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_that_expired_while_off_is_replaced_at_once() {
    let setup = setup().await;
    setup.fake.hooks.lifetime_secs.store(2, Ordering::SeqCst);
    let old = obtain(&setup.client, &Directory(setup.fake.directory()), &setup.account, None, NAME, &setup.cert_key, &setup.challenges, Duration::from_secs(20))
        .await
        .unwrap()
        .chain_der[0]
        .clone();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(validity(&old).unwrap().1 <= now(), "expired");
    setup.fake.hooks.lifetime_secs.store(0, Ordering::SeqCst);
    let (mut events, task) = keep(&setup, Some(old));
    // No waiting first: asked at once.
    assert!(matches!(next(&mut events, 5).await.1, Event::Asking));
    let (_, new) = issued(&mut events, 20).await;
    assert!(validity(&new).unwrap().1 > now() + 80 * 86_400);
    task.abort();
}

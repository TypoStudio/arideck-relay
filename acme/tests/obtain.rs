//! The whole of `obtain` against the fake CA in `fake_acme.rs`, which validates each challenge by
//! connecting to a local TLS acceptor that serves certificates from `Challenges` — the way the
//! relay will.

mod der_walk;
mod fake_acme;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use ari_acme::{key_der, needs_renewal, not_after, obtain, resolver_alpn_is_acme, AcmeError, Challenges, Directory, Issued, ACME_TLS_ALPN};
use p256::ecdsa::SigningKey;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer, ServerName, UnixTime};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::io::AsyncWriteExt;

use fake_acme::FakeAcme;

const NAME: &str = "deck.example.test";

/// Serves the challenge certificate for the SNI name when the ClientHello asks for exactly
/// `acme-tls/1`, and nothing otherwise — a real acceptor would fall back to its usual certificate.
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
}

async fn setup() -> Setup {
    let challenges = Challenges::new();
    let fake = FakeAcme::start(acceptor(challenges.clone()).await).await;
    // The provider the app and the relay install: aws-lc-rs, post-quantum key exchange first.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    Setup { fake, challenges, client }
}

fn key() -> SigningKey {
    SigningKey::random(&mut rand_core::OsRng)
}

async fn get(setup: &Setup, account: &SigningKey, cert: &SigningKey, deadline: Duration) -> Result<Issued, AcmeError> {
    let directory = Directory(setup.fake.directory());
    obtain(&setup.client, &directory, account, Some("ops@example.test"), NAME, cert, &setup.challenges, deadline).await
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

#[tokio::test(flavor = "multi_thread")]
async fn issues_a_certificate_that_verifies() {
    let setup = setup().await;
    let (account, cert_key) = (key(), key());
    let issued = get(&setup, &account, &cert_key, Duration::from_secs(30)).await.unwrap();

    assert_eq!(issued.chain_der.len(), 2);
    assert_eq!(issued.chain_der[1], setup.fake.ca_der);
    assert!(setup.challenges.is_empty(), "the challenge is taken out once validated");
    assert_eq!(setup.fake.hooks.validations.load(Ordering::SeqCst), 1);

    // The chain verifies with webpki against the test CA, for the name.
    let anchor_der = CertificateDer::from(setup.fake.ca_der.as_slice());
    let anchor = webpki::anchor_from_trusted_cert(&anchor_der).unwrap();
    let leaf = CertificateDer::from(issued.chain_der[0].as_slice());
    let leaf = webpki::EndEntityCert::try_from(&leaf).unwrap();
    leaf.verify_for_usage(&[webpki::aws_lc_rs::ECDSA_P256_SHA256], &[anchor], &[], UnixTime::now(), webpki::KeyUsage::server_auth(), None, None)
        .unwrap();
    leaf.verify_is_valid_for_subject_name(&ServerName::try_from(NAME).unwrap()).unwrap();
    assert!(leaf.verify_is_valid_for_subject_name(&ServerName::try_from("other.example.test").unwrap()).is_err());

    // Expiry: the fake issues for 90 days.
    assert_eq!(not_after(&issued.chain_der[0]), Some(issued.not_after_unix));
    assert!((issued.not_after_unix - (now() + 90 * 86_400)).abs() < 120, "{}", issued.not_after_unix);
    assert!(!needs_renewal(issued.not_after_unix, now()));
    assert!(needs_renewal(issued.not_after_unix, now() + 61 * 86_400));

    // The same account key again: the CA finds the account rather than making a second one.
    let again = get(&setup, &account, &key(), Duration::from_secs(30)).await.unwrap();
    assert_ne!(again.chain_der[0], issued.chain_der[0]);
    assert_eq!(setup.fake.accounts(), 1);
    assert!(setup.challenges.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_key_authorization_is_rejected_and_leaves_nothing() {
    let setup = setup().await;
    setup.fake.hooks.tamper_key_authorization.store(true, Ordering::SeqCst);
    let error = get(&setup, &key(), &key(), Duration::from_secs(30)).await.unwrap_err();
    match &error {
        AcmeError::Rejected { kind, detail, .. } => {
            assert_eq!(kind, "urn:ietf:params:acme:error:incorrectResponse");
            assert!(detail.contains("acmeIdentifier"), "{detail}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(error.code(), "rejected");
    assert!(setup.challenges.is_empty());
    let failures = setup.fake.hooks.failures.lock().unwrap().clone();
    assert_eq!(failures, vec!["acmeIdentifier does not match the key authorization".to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_nonce_is_retried_once() {
    let setup = setup().await;
    setup.fake.hooks.bad_nonces.store(1, Ordering::SeqCst);
    get(&setup, &key(), &key(), Duration::from_secs(30)).await.unwrap();
    assert_eq!(setup.fake.hooks.bad_nonces_sent.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn two_bad_nonces_in_a_row_give_up() {
    let setup = setup().await;
    setup.fake.hooks.bad_nonces.store(2, Ordering::SeqCst);
    let error = get(&setup, &key(), &key(), Duration::from_secs(30)).await.unwrap_err();
    assert!(matches!(&error, AcmeError::Rejected { status: 400, kind, .. } if kind == "urn:ietf:params:acme:error:badNonce"), "{error:?}");
    assert_eq!(setup.fake.hooks.bad_nonces_sent.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_deadline_ends_it_and_takes_the_challenge_out() {
    let setup = Arc::new(setup().await);
    setup.fake.hooks.hold_validation.store(true, Ordering::SeqCst);
    let running = {
        let setup = setup.clone();
        tokio::spawn(async move { get(&setup, &key(), &key(), Duration::from_secs(2)).await })
    };
    // While the CA "validates", the acceptor has the certificate to serve.
    let mut seen = false;
    for _ in 0..40 {
        if setup.challenges.get(NAME).is_some() {
            seen = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(seen, "the challenge certificate is served during validation");
    assert!(setup.challenges.get("DECK.example.test").is_some(), "names compare without case");
    assert_eq!(running.await.unwrap().unwrap_err(), AcmeError::Timeout);
    assert!(setup.challenges.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_that_cannot_be_proved_is_refused_before_any_request() {
    let setup = setup().await;
    let directory = Directory(setup.fake.directory());
    let error = obtain(&setup.client, &directory, &key(), None, "*.example.test", &key(), &setup.challenges, Duration::from_secs(5)).await.unwrap_err();
    assert_eq!(error.code(), "invalid_name");
    assert_eq!(setup.fake.accounts(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_ca_is_a_network_error() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let directory = Directory(url::Url::parse(&format!("http://{addr}/directory")).unwrap());
    // The provider the app and the relay install: aws-lc-rs, post-quantum key exchange first.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let error = obtain(&client, &directory, &key(), None, NAME, &key(), &Challenges::new(), Duration::from_secs(5)).await.unwrap_err();
    assert_eq!(error.code(), "network", "{error:?}");
}

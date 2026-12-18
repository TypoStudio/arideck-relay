//! A fake ACME CA for the tests: just enough of RFC 8555 over plain HTTP on 127.0.0.1, written
//! apart from the client so that the two check each other.
//!
//! It is strict where a real CA is: every request's JWS is verified (ES256 over the `jwk`, or over
//! the key of the account its `kid` names), every nonce must be one it issued and not yet used, and
//! the signed `url` must be the one posted to. A challenge is validated for real: it connects to the
//! validation address it was started with, does a TLS handshake with SNI = the name and ALPN =
//! [`acme-tls/1`], and checks the certificate it gets as RFC 8737 §3 asks. A CSR is checked with its
//! own key, and the certificate is issued by a P-256 test CA made at start, by hand in DER.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand_core::RngCore;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::der_walk;

/// What a test can make the fake do wrong, and what it counts.
#[derive(Default)]
pub struct Hooks {
    /// Expect a key authorization other than the right one, as if the client had made it wrong.
    pub tamper_key_authorization: AtomicBool,
    /// Refuse this many of the next signed requests with `badNonce`.
    pub bad_nonces: AtomicUsize,
    pub bad_nonces_sent: AtomicUsize,
    /// Never finish a validation: the authorization stays `pending`.
    pub hold_validation: AtomicBool,
    pub validations: AtomicUsize,
    /// Why each failed validation failed.
    pub failures: Mutex<Vec<String>>,
    /// The lifetime of the certificates issued, in seconds; 0 is 90 days. Set, `notBefore` is now.
    pub lifetime_secs: AtomicI64,
    /// Offer ARI (`renewalInfo` in the directory).
    pub ari: AtomicBool,
    /// The window ARI suggests, in Unix seconds; `None`: the middle third of the lifetime.
    pub ari_window: Mutex<Option<(i64, i64)>>,
    /// Refuse this many of the next orders with `serverInternal`.
    pub fail_orders: AtomicUsize,
    /// Every order's `replaces`, as sent.
    pub replaces: Mutex<Vec<String>>,
    /// Certificates issued, and ARI questions answered.
    pub issued: AtomicUsize,
    pub ari_asked: AtomicUsize,
}

pub struct FakeAcme {
    pub base: String,
    /// The test CA's certificate, the trust anchor for what this fake issues.
    pub ca_der: Vec<u8>,
    pub hooks: Arc<Hooks>,
    shared: Arc<Shared>,
}

struct Shared {
    base: String,
    validation_addr: SocketAddr,
    ca_key: SigningKey,
    ca_subject: Vec<u8>,
    ca_der: Vec<u8>,
    hooks: Arc<Hooks>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    nonces: HashSet<String>,
    next: u64,
    accounts: Vec<VerifyingKey>,
    orders: HashMap<u64, Order>,
    authzs: HashMap<u64, Authz>,
    /// Issued certificates by ARI identifier: their `notBefore` and `notAfter`.
    validity: HashMap<String, (i64, i64)>,
}

struct Order {
    account: usize,
    name: String,
    status: &'static str,
    authz: u64,
    chain_pem: Option<String>,
    error: Option<Value>,
}

struct Authz {
    account: usize,
    order: u64,
    name: String,
    status: &'static str,
    token: String,
    challenge: &'static str,
    error: Option<Value>,
}

impl FakeAcme {
    /// Starts the fake on 127.0.0.1. Challenges are validated by connecting to `validation_addr`.
    pub async fn start(validation_addr: SocketAddr) -> FakeAcme {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let ca_key = SigningKey::random(&mut rand_core::OsRng);
        let ca_subject = name_with_cn("Fake ACME Test CA");
        let ca_der = ca_certificate(&ca_key, &ca_subject);
        let hooks = Arc::new(Hooks::default());
        let shared = Arc::new(Shared {
            base: base.clone(),
            validation_addr,
            ca_key,
            ca_subject,
            ca_der: ca_der.clone(),
            hooks: hooks.clone(),
            state: Mutex::new(State::default()),
        });
        let serving = shared.clone();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let shared = serving.clone();
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(move |req| {
                        let shared = shared.clone();
                        async move { Ok::<_, Infallible>(handle(shared, req).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tcp), service).await;
                });
            }
        });
        FakeAcme { base, ca_der, hooks, shared }
    }

    pub fn directory(&self) -> url::Url {
        url::Url::parse(&format!("{}/directory", self.base)).unwrap()
    }

    pub fn accounts(&self) -> usize {
        self.shared.state.lock().unwrap().accounts.len()
    }
}

fn random_b64(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    rand_core::OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn reply(status: StatusCode, body: Value) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body.to_string())));
    *response.status_mut() = status;
    response.headers_mut().insert("content-type", "application/json".parse().unwrap());
    response
}

fn with(mut response: Response<Full<Bytes>>, header: &'static str, value: &str) -> Response<Full<Bytes>> {
    response.headers_mut().insert(header, value.parse().unwrap());
    response
}

fn problem(status: StatusCode, kind: &str, detail: &str) -> Response<Full<Bytes>> {
    let mut response = reply(status, json!({ "type": format!("urn:ietf:params:acme:error:{kind}"), "detail": detail, "status": status.as_u16() }));
    response.headers_mut().insert("content-type", "application/problem+json".parse().unwrap());
    response
}

async fn handle(shared: Arc<Shared>, req: Request<Incoming>) -> Response<Full<Bytes>> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let accept = req.headers().get("accept").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let body = match req.into_body().collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => return problem(StatusCode::BAD_REQUEST, "malformed", "unreadable body"),
    };
    let mut response = match (&method, path.as_str()) {
        (&Method::GET, "/directory") => {
            let mut directory = json!({
                "newNonce": format!("{}/new-nonce", shared.base),
                "newAccount": format!("{}/new-account", shared.base),
                "newOrder": format!("{}/new-order", shared.base),
                "meta": { "termsOfService": format!("{}/terms", shared.base) },
            });
            if shared.hooks.ari.load(Ordering::SeqCst) {
                directory["renewalInfo"] = json!(format!("{}/renewal-info", shared.base));
            }
            reply(StatusCode::OK, directory)
        }
        (&Method::GET, p) if p.starts_with("/renewal-info/") && shared.hooks.ari.load(Ordering::SeqCst) => renewal_info(&shared, &p["/renewal-info/".len()..]),
        (&Method::HEAD, "/new-nonce") => Response::new(Full::new(Bytes::new())),
        (&Method::POST, _) => signed(&shared, &path, &accept, &body),
        _ => problem(StatusCode::NOT_FOUND, "malformed", "no such resource"),
    };
    let nonce = random_b64(16);
    shared.state.lock().unwrap().nonces.insert(nonce.clone());
    response.headers_mut().insert("replay-nonce", nonce.parse().unwrap());
    response.headers_mut().insert("cache-control", "no-store".parse().unwrap());
    response
}

struct Verified {
    account: Option<usize>,
    key: VerifyingKey,
    /// `None` for POST-as-GET.
    payload: Option<Value>,
}

fn key_from_jwk(jwk: &Value) -> Option<VerifyingKey> {
    if jwk["kty"] != "EC" || jwk["crv"] != "P-256" || jwk.get("d").is_some() {
        return None;
    }
    let x = URL_SAFE_NO_PAD.decode(jwk["x"].as_str()?).ok()?;
    let y = URL_SAFE_NO_PAD.decode(jwk["y"].as_str()?).ok()?;
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    VerifyingKey::from_sec1_bytes(&[&[4u8][..], &x, &y].concat()).ok()
}

/// RFC 7638, for a P-256 key, written out on its own.
pub fn thumbprint(key: &VerifyingKey) -> String {
    let point = key.to_encoded_point(false);
    let x = URL_SAFE_NO_PAD.encode(point.x().unwrap());
    let y = URL_SAFE_NO_PAD.encode(point.y().unwrap());
    URL_SAFE_NO_PAD.encode(Sha256::digest(format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#)))
}

fn verify(shared: &Shared, path: &str, body: &[u8]) -> Result<Verified, Response<Full<Bytes>>> {
    let malformed = |detail: &str| problem(StatusCode::BAD_REQUEST, "malformed", detail);
    let jws: Value = serde_json::from_slice(body).map_err(|_| malformed("not JSON"))?;
    let (Some(protected), Some(payload), Some(signature)) = (jws["protected"].as_str(), jws["payload"].as_str(), jws["signature"].as_str()) else {
        return Err(malformed("not a flattened JWS"));
    };
    let header: Value = URL_SAFE_NO_PAD
        .decode(protected)
        .ok()
        .and_then(|h| serde_json::from_slice(&h).ok())
        .ok_or_else(|| malformed("protected header"))?;
    if header["alg"] != "ES256" {
        return Err(problem(StatusCode::BAD_REQUEST, "badSignatureAlgorithm", "ES256 only"));
    }
    {
        let mut state = shared.state.lock().unwrap();
        let known = header["nonce"].as_str().is_some_and(|n| state.nonces.remove(n));
        // Under the state lock, so a plain load and store cannot race another request.
        let left = shared.hooks.bad_nonces.load(Ordering::SeqCst);
        let forced = left > 0;
        if forced {
            shared.hooks.bad_nonces.store(left - 1, Ordering::SeqCst);
        }
        if forced {
            shared.hooks.bad_nonces_sent.fetch_add(1, Ordering::SeqCst);
        }
        if forced || !known {
            return Err(problem(StatusCode::BAD_REQUEST, "badNonce", "nonce unknown or used"));
        }
    }
    if header["url"] != format!("{}{path}", shared.base) {
        return Err(problem(StatusCode::UNAUTHORIZED, "unauthorized", "the signed url is not this one"));
    }
    let (key, account) = match (header.get("jwk"), header.get("kid")) {
        (Some(jwk), None) if path == "/new-account" => (key_from_jwk(jwk).ok_or_else(|| malformed("jwk"))?, None),
        (None, Some(kid)) if path != "/new-account" => {
            let id = kid
                .as_str()
                .and_then(|k| k.strip_prefix(&format!("{}/acct/", shared.base)))
                .and_then(|id| id.parse::<usize>().ok());
            let state = shared.state.lock().unwrap();
            match id.and_then(|id| state.accounts.get(id).map(|k| (*k, id))) {
                Some((key, id)) => (key, Some(id)),
                None => return Err(problem(StatusCode::BAD_REQUEST, "accountDoesNotExist", "no such account")),
            }
        }
        _ => return Err(malformed("jwk for newAccount, kid for the rest")),
    };
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .ok()
        .and_then(|s| Signature::from_slice(&s).ok())
        .ok_or_else(|| malformed("signature is not 64 bytes"))?;
    key.verify(format!("{protected}.{payload}").as_bytes(), &signature)
        .map_err(|_| problem(StatusCode::UNAUTHORIZED, "unauthorized", "bad signature"))?;
    let payload = if payload.is_empty() {
        None
    } else {
        Some(URL_SAFE_NO_PAD.decode(payload).ok().and_then(|p| serde_json::from_slice(&p).ok()).ok_or_else(|| malformed("payload"))?)
    };
    Ok(Verified { account, key, payload })
}

fn signed(shared: &Arc<Shared>, path: &str, accept: &str, body: &[u8]) -> Response<Full<Bytes>> {
    let request = match verify(shared, path, body) {
        Ok(request) => request,
        Err(response) => return response,
    };
    let mut parts = path.trim_start_matches('/').splitn(2, '/');
    let (route, id) = (parts.next().unwrap_or_default(), parts.next().and_then(|id| id.parse::<u64>().ok()));
    if route == "new-account" {
        return new_account(shared, request);
    }
    let Some(account) = request.account else { return problem(StatusCode::BAD_REQUEST, "malformed", "kid") };
    match (route, id) {
        ("new-order", None) => new_order(shared, account, request.payload),
        ("authz", Some(id)) if request.payload.is_none() => authz(shared, account, id),
        ("chall", Some(id)) if request.payload.as_ref().is_some_and(Value::is_object) => challenge(shared, account, id),
        ("finalize", Some(id)) => finalize(shared, account, id, request.payload),
        ("order", Some(id)) if request.payload.is_none() => order(shared, account, id),
        ("cert", Some(id)) if request.payload.is_none() => certificate(shared, account, id, accept),
        _ => problem(StatusCode::BAD_REQUEST, "malformed", "no such resource, or the wrong payload for it"),
    }
}

fn new_account(shared: &Shared, request: Verified) -> Response<Full<Bytes>> {
    let payload = request.payload.unwrap_or(Value::Null);
    if payload["termsOfServiceAgreed"] != true {
        return problem(StatusCode::FORBIDDEN, "userActionRequired", "agree to the terms");
    }
    let mut state = shared.state.lock().unwrap();
    let (id, status) = match state.accounts.iter().position(|k| *k == request.key) {
        Some(id) => (id, StatusCode::OK),
        None => {
            state.accounts.push(request.key);
            (state.accounts.len() - 1, StatusCode::CREATED)
        }
    };
    let response = reply(status, json!({ "status": "valid", "contact": payload["contact"] }));
    with(response, "location", &format!("{}/acct/{id}", shared.base))
}

fn order_json(shared: &Shared, id: u64, order: &Order) -> Value {
    let mut doc = json!({
        "status": order.status,
        "identifiers": [{ "type": "dns", "value": order.name }],
        "authorizations": [format!("{}/authz/{}", shared.base, order.authz)],
        "finalize": format!("{}/finalize/{id}", shared.base),
    });
    if order.status == "valid" {
        doc["certificate"] = json!(format!("{}/cert/{id}", shared.base));
    }
    if let Some(error) = &order.error {
        doc["error"] = error.clone();
    }
    doc
}

fn authz_json(shared: &Shared, id: u64, authz: &Authz) -> Value {
    let mut tls = json!({ "type": "tls-alpn-01", "url": format!("{}/chall/{id}", shared.base), "token": authz.token, "status": authz.challenge });
    if let Some(error) = &authz.error {
        tls["error"] = error.clone();
    }
    json!({
        "status": authz.status,
        "identifier": { "type": "dns", "value": authz.name },
        "challenges": [
            // Offered first, so the client has to pick.
            { "type": "http-01", "url": format!("{}/chall-http/{id}", shared.base), "token": authz.token, "status": "pending" },
            tls,
        ],
    })
}

/// RFC 9773 §4.2, for a certificate this fake issued.
fn renewal_info(shared: &Shared, id: &str) -> Response<Full<Bytes>> {
    shared.hooks.ari_asked.fetch_add(1, Ordering::SeqCst);
    let Some(&(not_before, not_after)) = shared.state.lock().unwrap().validity.get(id) else {
        return problem(StatusCode::NOT_FOUND, "malformed", "no such certificate");
    };
    let life = not_after - not_before;
    let (start, end) = shared.hooks.ari_window.lock().unwrap().unwrap_or((not_before + life / 3, not_before + 2 * life / 3));
    let doc = json!({ "suggestedWindow": { "start": rfc3339(start), "end": rfc3339(end) } });
    with(reply(StatusCode::OK, doc), "retry-after", "1")
}

fn new_order(shared: &Shared, account: usize, payload: Option<Value>) -> Response<Full<Bytes>> {
    let payload = payload.unwrap_or(Value::Null);
    if let Some(replaces) = payload["replaces"].as_str() {
        shared.hooks.replaces.lock().unwrap().push(replaces.to_string());
    }
    let left = shared.hooks.fail_orders.load(Ordering::SeqCst);
    if left > 0 {
        shared.hooks.fail_orders.store(left - 1, Ordering::SeqCst);
        return problem(StatusCode::INTERNAL_SERVER_ERROR, "serverInternal", "told to fail");
    }
    let name = match payload["identifiers"].as_array().map(Vec::as_slice) {
        Some([one]) if one["type"] == "dns" => one["value"].as_str().unwrap_or_default().to_string(),
        _ => return problem(StatusCode::BAD_REQUEST, "malformed", "one dns identifier"),
    };
    let mut state = shared.state.lock().unwrap();
    state.next += 2;
    let (order_id, authz_id) = (state.next - 1, state.next);
    state.authzs.insert(authz_id, Authz { account, order: order_id, name: name.clone(), status: "pending", token: random_b64(32), challenge: "pending", error: None });
    let order = Order { account, name, status: "pending", authz: authz_id, chain_pem: None, error: None };
    let response = reply(StatusCode::CREATED, order_json(shared, order_id, &order));
    state.orders.insert(order_id, order);
    with(response, "location", &format!("{}/order/{order_id}", shared.base))
}

fn not_yours() -> Response<Full<Bytes>> {
    problem(StatusCode::NOT_FOUND, "malformed", "no such resource for this account")
}

fn authz(shared: &Shared, account: usize, id: u64) -> Response<Full<Bytes>> {
    let state = shared.state.lock().unwrap();
    let Some(authz) = state.authzs.get(&id).filter(|a| a.account == account) else { return not_yours() };
    let response = reply(StatusCode::OK, authz_json(shared, id, authz));
    if authz.status == "pending" {
        with(response, "retry-after", "0")
    } else {
        response
    }
}

fn challenge(shared: &Arc<Shared>, account: usize, id: u64) -> Response<Full<Bytes>> {
    let mut state = shared.state.lock().unwrap();
    let Some(authz) = state.authzs.get_mut(&id).filter(|a| a.account == account) else { return not_yours() };
    if authz.challenge == "pending" {
        authz.challenge = "processing";
        tokio::spawn(validate(shared.clone(), id));
    }
    let doc = json!({ "type": "tls-alpn-01", "url": format!("{}/chall/{id}", shared.base), "token": authz.token, "status": authz.challenge });
    with(reply(StatusCode::OK, doc), "link", &format!("<{}/authz/{id}>;rel=\"up\"", shared.base))
}

/// The validation of RFC 8737 §3, against the address the fake was started with.
async fn validate(shared: Arc<Shared>, id: u64) {
    shared.hooks.validations.fetch_add(1, Ordering::SeqCst);
    if shared.hooks.hold_validation.load(Ordering::SeqCst) {
        return;
    }
    let (name, token, account_key) = {
        let state = shared.state.lock().unwrap();
        let authz = &state.authzs[&id];
        (authz.name.clone(), authz.token.clone(), state.accounts[authz.account])
    };
    let mut key_authorization = format!("{token}.{}", thumbprint(&account_key));
    if shared.hooks.tamper_key_authorization.load(Ordering::SeqCst) {
        key_authorization.push('x');
    }
    let expected: [u8; 32] = Sha256::digest(key_authorization.as_bytes()).into();
    let result = tls_alpn_01(shared.validation_addr, &name, &expected).await;
    let mut state = shared.state.lock().unwrap();
    let authz = state.authzs.get_mut(&id).unwrap();
    let order_id = authz.order;
    let error = match &result {
        Ok(()) => {
            authz.status = "valid";
            authz.challenge = "valid";
            None
        }
        Err(reason) => {
            authz.status = "invalid";
            authz.challenge = "invalid";
            let error = json!({ "type": "urn:ietf:params:acme:error:incorrectResponse", "detail": reason, "status": 403 });
            authz.error = Some(error.clone());
            Some(error)
        }
    };
    let order = state.orders.get_mut(&order_id).unwrap();
    match error {
        None => order.status = "ready",
        Some(error) => {
            order.status = "invalid";
            order.error = Some(error);
        }
    }
    drop(state);
    if let Err(reason) = result {
        shared.hooks.failures.lock().unwrap().push(reason);
    }
}

/// Accepts any certificate: a challenge certificate is self-signed by design, and RFC 8737 asks the
/// CA to check its contents, not who made it. The handshake signature is still checked, against the
/// certificate's key — through the raw key, since webpki refuses the critical `acmeIdentifier`.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.3 only".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let spki = der_walk::certificate(cert.as_ref()).ok_or_else(|| rustls::Error::General("unreadable certificate".into()))?.spki;
        rustls::crypto::verify_tls13_signature_with_raw_key(
            message,
            &rustls::pki_types::SubjectPublicKeyInfoDer::from(spki),
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

async fn tls_alpn_01(addr: SocketAddr, name: &str, expected: &[u8; 32]) -> Result<(), String> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(name.to_string()).map_err(|e| e.to_string())?;
    let within = Duration::from_secs(5);
    let tcp = tokio::time::timeout(within, tokio::net::TcpStream::connect(addr)).await.map_err(|_| "connect timed out")?.map_err(|e| e.to_string())?;
    let tls = tokio::time::timeout(within, connector.connect(server_name, tcp)).await.map_err(|_| "handshake timed out")?.map_err(|e| format!("handshake: {e}"))?;
    let (_, connection) = tls.get_ref();
    if connection.alpn_protocol() != Some(b"acme-tls/1") {
        return Err("acme-tls/1 was not negotiated".into());
    }
    let cert = connection.peer_certificates().and_then(|c| c.first()).ok_or("no certificate")?;
    check_challenge_certificate(cert.as_ref(), name, expected)
}

/// RFC 8737 §3: the SAN is exactly the name, and the critical `acmeIdentifier` holds the hash.
pub fn check_challenge_certificate(der: &[u8], name: &str, expected: &[u8; 32]) -> Result<(), String> {
    let cert = der_walk::certificate(der).ok_or("the certificate does not parse")?;
    let once = |oid: &[u8]| {
        let mut found = cert.extensions.iter().filter(|e| e.oid == oid);
        match (found.next(), found.next()) {
            (Some(e), None) => Ok(e),
            (None, _) => Err("missing extension".to_string()),
            _ => Err("repeated extension".to_string()),
        }
    };
    let san = once(der_walk::OID_SAN)?;
    if der_walk::general_names(san.value) != Some(vec![(0x82, name.as_bytes())]) {
        return Err("the SAN is not exactly the name".into());
    }
    let identifier = once(der_walk::OID_ACME_IDENTIFIER)?;
    if !identifier.critical {
        return Err("acmeIdentifier is not critical".into());
    }
    if identifier.value != [&[0x04, 0x20][..], expected].concat() {
        return Err("acmeIdentifier does not match the key authorization".into());
    }
    Ok(())
}

fn finalize(shared: &Shared, account: usize, id: u64, payload: Option<Value>) -> Response<Full<Bytes>> {
    let mut state = shared.state.lock().unwrap();
    let Some(order) = state.orders.get_mut(&id).filter(|o| o.account == account) else { return not_yours() };
    if order.status != "ready" {
        return problem(StatusCode::FORBIDDEN, "orderNotReady", "the order is not ready");
    }
    let csr = payload.as_ref().and_then(|p| p["csr"].as_str()).and_then(|c| URL_SAFE_NO_PAD.decode(c).ok());
    let spki = match csr.as_deref().ok_or("no csr").and_then(|der| check_csr(der, &order.name)) {
        Ok(spki) => spki,
        Err(reason) => return problem(StatusCode::BAD_REQUEST, "badCSR", reason),
    };
    let name = order.name.clone();
    let (leaf, ari_id, validity) = issue(shared, &name, &spki);
    shared.hooks.issued.fetch_add(1, Ordering::SeqCst);
    state.validity.insert(ari_id, validity);
    let order = state.orders.get_mut(&id).unwrap();
    order.chain_pem = Some(format!("{}{}", pem(&leaf), pem(&shared.ca_der)));
    order.status = "processing";
    let response = reply(StatusCode::OK, order_json(shared, id, order));
    with(response, "retry-after", "0")
}

/// The CSR's key (its whole SPKI) once its signature and names check out.
fn check_csr(der: &[u8], name: &str) -> Result<Vec<u8>, &'static str> {
    let csr = der_walk::csr(der).ok_or("the CSR does not parse")?;
    if csr.version != [0] || csr.signature_algorithm != der_walk::OID_ECDSA_SHA256 {
        return Err("version or algorithm");
    }
    let key = der_walk::spki_point(csr.spki).and_then(|p| VerifyingKey::from_sec1_bytes(p).ok()).ok_or("not a P-256 key")?;
    let signature = Signature::from_der(csr.signature).map_err(|_| "signature encoding")?;
    key.verify(csr.info, &signature).map_err(|_| "the CSR's signature does not verify")?;
    if der_walk::common_name(csr.subject).is_some_and(|cn| cn != name.as_bytes()) {
        return Err("the common name is another name");
    }
    let san = csr.extensions.iter().find(|e| e.oid == der_walk::OID_SAN).ok_or("no SAN requested")?;
    if der_walk::general_names(san.value) != Some(vec![(0x82, name.as_bytes())]) {
        return Err("the SAN is not exactly the name");
    }
    Ok(csr.spki.to_vec())
}

fn order(shared: &Shared, account: usize, id: u64) -> Response<Full<Bytes>> {
    let mut state = shared.state.lock().unwrap();
    let Some(order) = state.orders.get_mut(&id).filter(|o| o.account == account) else { return not_yours() };
    // Issued at finalize; "processing" lasts until the client next asks, so it has to poll once.
    if order.status == "processing" && order.chain_pem.is_some() {
        order.status = "valid";
    }
    let response = reply(StatusCode::OK, order_json(shared, id, order));
    if matches!(order.status, "pending" | "processing") {
        with(response, "retry-after", "0")
    } else {
        response
    }
}

fn certificate(shared: &Shared, account: usize, id: u64, accept: &str) -> Response<Full<Bytes>> {
    let state = shared.state.lock().unwrap();
    let Some(order) = state.orders.get(&id).filter(|o| o.account == account && o.status == "valid") else { return not_yours() };
    if accept != "application/pem-certificate-chain" {
        return problem(StatusCode::NOT_ACCEPTABLE, "malformed", "PEM chains only");
    }
    let mut response = Response::new(Full::new(Bytes::from(order.chain_pem.clone().unwrap_or_default())));
    response.headers_mut().insert("content-type", "application/pem-certificate-chain".parse().unwrap());
    response
}

// ---- The test CA, by hand in DER.

fn len(n: usize) -> Vec<u8> {
    match n {
        0..=0x7f => vec![n as u8],
        0x80..=0xff => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    [&[tag][..], &len(body.len()), body].concat()
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn oid(body: &[u8]) -> Vec<u8> {
    tlv(0x06, body)
}

fn name_with_cn(cn: &str) -> Vec<u8> {
    seq(&[tlv(0x31, &seq(&[oid(der_walk::OID_COMMON_NAME), tlv(0x0c, cn.as_bytes())]))])
}

fn extension(id: &[u8], critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut parts = vec![oid(id)];
    if critical {
        parts.push(vec![0x01, 0x01, 0xff]);
    }
    parts.push(tlv(0x04, &value));
    seq(&parts)
}

fn serial() -> Vec<u8> {
    let mut serial = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut serial);
    serial[0] = (serial[0] & 0x7f) | 0x01;
    tlv(0x02, &serial)
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

/// UTCTime, which is all a test running before 2050 needs.
fn utc_time(unix: i64) -> Vec<u8> {
    let (days, secs) = (unix.div_euclid(86_400), unix.rem_euclid(86_400));
    // Civil date from days since 1970 (H. Hinnant), again written apart from the crate's.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    assert!((1950..2050).contains(&y));
    tlv(0x17, format!("{:02}{m:02}{d:02}{:02}{:02}{:02}Z", y % 100, secs / 3600, secs / 60 % 60, secs % 60).as_bytes())
}

fn spki(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_encoded_point(false);
    seq(&[seq(&[oid(der_walk::OID_EC_PUBLIC_KEY), oid(der_walk::OID_P256)]), tlv(0x03, &[&[0u8][..], point.as_bytes()].concat())])
}

fn signed_certificate(tbs: Vec<u8>, key: &SigningKey) -> Vec<u8> {
    let signature: Signature = key.sign(&tbs);
    let algorithm = seq(&[oid(der_walk::OID_ECDSA_SHA256)]);
    seq(&[tbs, algorithm, tlv(0x03, &[&[0u8][..], signature.to_der().as_bytes()].concat())])
}

const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

fn ca_certificate(key: &SigningKey, subject: &[u8]) -> Vec<u8> {
    let now = now();
    let extensions = seq(&[
        extension(OID_BASIC_CONSTRAINTS, true, seq(&[vec![0x01, 0x01, 0xff]])),
        // keyCertSign and cRLSign.
        extension(OID_KEY_USAGE, true, vec![0x03, 0x02, 0x01, 0x06]),
    ]);
    let tbs = seq(&[
        vec![0xa0, 0x03, 0x02, 0x01, 0x02],
        serial(),
        seq(&[oid(der_walk::OID_ECDSA_SHA256)]),
        subject.to_vec(),
        seq(&[utc_time(now - 86_400), utc_time(now + 365 * 86_400)]),
        subject.to_vec(),
        spki(key),
        tlv(0xa3, &extensions),
    ]);
    signed_certificate(tbs, key)
}

/// A server certificate for `name` and the CSR's key, issued by the test CA: 90 days, or the
/// lifetime the hooks set. With its ARI identifier and validity.
fn issue(shared: &Shared, name: &str, spki: &[u8]) -> (Vec<u8>, String, (i64, i64)) {
    let now = now();
    let set = shared.hooks.lifetime_secs.load(Ordering::SeqCst);
    let (not_before, not_after) = if set > 0 { (now, now + set) } else { (now - 3600, now + 90 * 86_400) };
    let key_id = ca_key_id(shared);
    let serial = serial();
    let extensions = seq(&[
        // authorityKeyIdentifier: keyIdentifier [0].
        extension(OID_AKI, false, seq(&[tlv(0x80, &key_id)])),
        extension(OID_BASIC_CONSTRAINTS, true, seq(&[])),
        // digitalSignature.
        extension(OID_KEY_USAGE, true, vec![0x03, 0x02, 0x07, 0x80]),
        extension(OID_EXT_KEY_USAGE, false, seq(&[oid(OID_SERVER_AUTH)])),
        extension(der_walk::OID_SAN, false, seq(&[tlv(0x82, name.as_bytes())])),
    ]);
    let tbs = seq(&[
        vec![0xa0, 0x03, 0x02, 0x01, 0x02],
        serial.clone(),
        seq(&[oid(der_walk::OID_ECDSA_SHA256)]),
        shared.ca_subject.clone(),
        seq(&[utc_time(not_before), utc_time(not_after)]),
        name_with_cn(name),
        spki.to_vec(),
        tlv(0xa3, &extensions),
    ]);
    // The serial's contents: past its tag and one-byte length.
    let ari_id = format!("{}.{}", URL_SAFE_NO_PAD.encode(&key_id), URL_SAFE_NO_PAD.encode(&serial[2..]));
    (signed_certificate(tbs, &shared.ca_key), ari_id, (not_before, not_after))
}

const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23];

/// The test CA's key identifier: the first 20 bytes of the SHA-256 of its public key.
fn ca_key_id(shared: &Shared) -> Vec<u8> {
    Sha256::digest(shared.ca_key.verifying_key().to_encoded_point(false).as_bytes())[..20].to_vec()
}

/// RFC 3339 in UTC, written apart from the crate's reader.
fn rfc3339(unix: i64) -> String {
    let utc = utc_time(unix);
    let t = std::str::from_utf8(&utc[2..]).unwrap();
    format!("20{}-{}-{}T{}:{}:{}Z", &t[0..2], &t[2..4], &t[4..6], &t[6..8], &t[8..10], &t[10..12])
}

fn pem(der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

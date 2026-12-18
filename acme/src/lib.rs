//! A small ACME client (RFC 8555) that gets a certificate for one DNS name, proving the name with
//! TLS-ALPN-01 (RFC 8737): the CA connects to the name on port 443, asks for the `acme-tls/1`
//! protocol, and expects a self-signed certificate that carries a hash only this account could make.
//!
//! Only what the deck needs: one name, an ECDSA P-256 account key and certificate key, no wildcards,
//! no revocation, no key change. The TLS side stays with the caller: [`obtain`] puts the challenge
//! certificate into a [`Challenges`] map, and whatever accepts TLS for the name serves it from there
//! when the client's ALPN is exactly `acme-tls/1` ([`resolver_alpn_is_acme`]).
//!
//! The directory URL decides the scheme: an `https` directory and every URL it leads to must be
//! `https`. An `http` directory is taken as it is, because the tests run a fake CA on plain HTTP
//! on 127.0.0.1; the deck accepts an `http` directory only in debug builds.
//!
//! Nothing here logs. Keys never appear in an error or a `Debug` print.

mod der;
mod jws;
mod renew;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use p256::ecdsa::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use url::Url;

pub use der::{challenge_cert_der, csr_der, key_der, not_after, self_signed_der, validity};
pub use renew::{cert_id, keep_renewed, lifetime_point, next_renewal, parse_rfc3339, renewal_info, retry_pause, sleep_until, Basis, Due, Event, RenewalInfo, Timing};
pub use jws::Account;

/// The ALPN protocol of TLS-ALPN-01 (RFC 8737 §6.2).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// How long one HTTP request may take. The whole of [`obtain`] has its own deadline on top.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest reply read. A certificate chain is a few kilobytes; anything near this is not one.
const MAX_BODY: usize = 1 << 20;
/// The most certificates taken from one chain.
const MAX_CHAIN: usize = 8;
/// Polling: the wait when the CA names none, and the bounds put on the wait it names. A CA that
/// says "0" still gets a short pause; one that says "an hour" is asked again sooner, and the
/// deadline ends it either way.
const POLL_DEFAULT: Duration = Duration::from_secs(1);
const POLL_MIN: Duration = Duration::from_millis(200);
const POLL_MAX: Duration = Duration::from_secs(10);
/// Past this many replies of "still working" the CA is not going to finish.
const MAX_POLLS: usize = 120;
/// A problem's `detail` is cut to this many characters before it goes into an error.
const MAX_DETAIL: usize = 300;

/// The ACME directory: the one URL a CA publishes, which names all the others.
#[derive(Clone, Debug)]
pub struct Directory(pub Url);

/// A certificate obtained: the chain as the CA sent it, leaf first, and when the leaf expires.
#[derive(Clone, Debug)]
pub struct Issued {
    pub chain_der: Vec<Vec<u8>>,
    pub not_after_unix: i64,
}

/// The challenge certificates being validated right now, by name. [`obtain`] puts one in before it
/// tells the CA to look, and takes it out again however it ends; the TLS acceptor reads it.
pub struct Challenges {
    entries: Mutex<HashMap<String, (Vec<u8>, SigningKey)>>,
}

// By hand, so a debug print shows which names are pending and never a key.
impl std::fmt::Debug for Challenges {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<String> = self.lock().keys().cloned().collect();
        f.debug_struct("Challenges").field("names", &names).finish()
    }
}

impl Challenges {
    pub fn new() -> Arc<Challenges> {
        Arc::new(Challenges { entries: Mutex::new(HashMap::new()) })
    }

    // A panic while the map was held cannot leave it half-written (every change is one insert or
    // remove), so a poisoned lock is still safe to use.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, (Vec<u8>, SigningKey)>> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// What a TLS acceptor serves when the ClientHello's ALPN is exactly `acme-tls/1` and SNI is
    /// `name`: the self-signed challenge certificate (RFC 8737) and its key, while an order is being
    /// validated. Names compare without case, as DNS names do.
    pub fn get(&self, name: &str) -> Option<(Vec<u8>, SigningKey)> {
        self.lock().get(&name.to_ascii_lowercase()).cloned()
    }

    /// Whether no challenge is pending.
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    fn put<'a>(&'a self, name: &str, cert: Vec<u8>, key: SigningKey) -> Placed<'a> {
        self.lock().insert(name.to_string(), (cert.clone(), key));
        Placed { challenges: self, name: name.to_string(), cert }
    }
}

/// A challenge certificate in the map. Dropping it takes the certificate out — on success, on an
/// error, and when the deadline drops the whole [`obtain`] future — unless another order for the
/// same name has put its own in since.
struct Placed<'a> {
    challenges: &'a Challenges,
    name: String,
    cert: Vec<u8>,
}

impl Drop for Placed<'_> {
    fn drop(&mut self) {
        let mut entries = self.challenges.lock();
        if entries.get(&self.name).is_some_and(|(cert, _)| *cert == self.cert) {
            entries.remove(&self.name);
        }
    }
}

/// Whether a ClientHello is a TLS-ALPN-01 validation: it offers exactly one protocol, and that is
/// `acme-tls/1` (RFC 8737 §3). Pass it `rustls::server::ClientHello::alpn()`. Anything else — no
/// ALPN, or `acme-tls/1` among others — is an ordinary connection and must get the ordinary
/// certificate.
pub fn resolver_alpn_is_acme<'a>(alpn: Option<impl Iterator<Item = &'a [u8]>>) -> bool {
    let Some(mut protocols) = alpn else { return false };
    protocols.next() == Some(ACME_TLS_ALPN) && protocols.next().is_none()
}

/// Whether a certificate expiring at `not_after_unix` should be renewed `now_unix`: when fewer than
/// 30 days are left. Kept for callers that know only the expiry; it does not fit certificates
/// shorter than 90 days — prefer [`keep_renewed`], which renews at two-thirds of the actual
/// lifetime or when the CA's renewal information (ARI) says.
pub fn needs_renewal(not_after_unix: i64, now_unix: i64) -> bool {
    not_after_unix.saturating_sub(now_unix) < 30 * 24 * 3600
}

/// What went wrong getting a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcmeError {
    /// The name is not one a CA could issue for here: not a plain DNS name, or a wildcard, which
    /// TLS-ALPN-01 cannot prove.
    InvalidName(String),
    /// The CA sent a URL that is not `https` (with an `https` directory), or the directory itself is
    /// neither `http` nor `https`.
    InsecureUrl(String),
    /// The CA could not be reached, or a connection broke.
    Network(String),
    /// The CA answered something this client does not understand.
    Protocol(String),
    /// The CA said no. `status` is the HTTP status of the reply that said it: an error status, or
    /// 200 when an authorization or order it reported turned `invalid`. `kind` is the problem type
    /// (`urn:ietf:params:acme:error:…`), empty when there was none.
    Rejected { status: u16, kind: String, detail: String },
    /// The CA offered no `tls-alpn-01` challenge for the name.
    NoChallenge,
    /// The deadline passed.
    Timeout,
}

impl AcmeError {
    /// A short, stable name for the error, for the app's messages and logs.
    pub fn code(&self) -> &'static str {
        match self {
            AcmeError::InvalidName(_) => "invalid_name",
            AcmeError::InsecureUrl(_) => "insecure_url",
            AcmeError::Network(_) => "network",
            AcmeError::Protocol(_) => "protocol",
            AcmeError::Rejected { kind, .. } if kind.ends_with(":rateLimited") => "rate_limited",
            AcmeError::Rejected { .. } => "rejected",
            AcmeError::NoChallenge => "no_challenge",
            AcmeError::Timeout => "timeout",
        }
    }
}

impl std::fmt::Display for AcmeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AcmeError::InvalidName(name) => write!(f, "not a name a certificate can be had for: {name}"),
            AcmeError::InsecureUrl(url) => write!(f, "the CA gave a URL that is not https: {url}"),
            AcmeError::Network(e) => write!(f, "could not reach the CA: {e}"),
            AcmeError::Protocol(e) => write!(f, "unexpected reply from the CA: {e}"),
            AcmeError::Rejected { status, kind, detail } => write!(f, "the CA refused ({status} {kind}): {detail}"),
            AcmeError::NoChallenge => write!(f, "the CA offered no tls-alpn-01 challenge"),
            AcmeError::Timeout => write!(f, "the CA did not finish in time"),
        }
    }
}

impl std::error::Error for AcmeError {}

fn protocol(what: impl Into<String>) -> AcmeError {
    AcmeError::Protocol(what.into())
}

fn network(e: reqwest::Error) -> AcmeError {
    if e.is_timeout() {
        AcmeError::Timeout
    } else {
        AcmeError::Network(e.to_string())
    }
}

fn cut(text: &str) -> String {
    text.chars().take(MAX_DETAIL).collect()
}

/// An RFC 7807 problem document, as far as it is read here.
fn rejected(status: u16, problem: &Value) -> AcmeError {
    let kind = problem["type"].as_str().unwrap_or_default();
    let mut detail = problem["detail"].as_str().unwrap_or_default().to_string();
    // A CA explains a failed validation in a subproblem as often as in the detail.
    if let Some(sub) = problem["subproblems"].as_array().and_then(|s| s.first()) {
        if let Some(more) = sub["detail"].as_str() {
            detail = if detail.is_empty() { more.to_string() } else { format!("{detail}; {more}") };
        }
    }
    AcmeError::Rejected { status, kind: cut(kind), detail: cut(&detail) }
}

/// Lower-cases `name` and checks it is a plain DNS name: letters, digits and hyphens in labels of
/// 1–63, at most 253 in all. No wildcard, no trailing dot.
fn dns_name(name: &str) -> Result<String, AcmeError> {
    let lower = name.to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if lower.is_empty() || lower.len() > 253 || !lower.split('.').all(label_ok) {
        return Err(AcmeError::InvalidName(cut(name)));
    }
    Ok(lower)
}

/// One reply, read whole (up to [`MAX_BODY`]).
struct Reply {
    status: u16,
    location: Option<String>,
    retry_after: Option<Duration>,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Result<Value, AcmeError> {
        serde_json::from_slice(&self.body).map_err(|_| protocol("a reply that is not JSON"))
    }
}

async fn read(response: reqwest::Response) -> Result<Reply, AcmeError> {
    let status = response.status().as_u16();
    let header = |name: &str| response.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
    // Absolute in practice; a relative one is taken against the URL that was asked.
    let location = header("location").and_then(|l| response.url().join(&l).ok()).map(String::from);
    // Seconds only; an HTTP-date falls back to the default wait.
    let retry_after = header("retry-after").and_then(|v| v.trim().parse::<u64>().ok()).map(Duration::from_secs);
    let mut response = response;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(network)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(protocol("a reply over 1 MiB"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Reply { status, location, retry_after, body })
}

fn nonce_of(response: &reqwest::Response) -> Option<String> {
    response.headers().get("replay-nonce").and_then(|v| v.to_str().ok()).map(str::to_string)
}

/// A URL the CA gave, checked: `https`, or `http` when the directory was.
fn checked(text: &str, allow_http: bool) -> Result<Url, AcmeError> {
    let url = Url::parse(text).map_err(|_| protocol(format!("a URL that does not parse: {}", cut(text))))?;
    match url.scheme() {
        "https" => Ok(url),
        "http" if allow_http => Ok(url),
        _ => Err(AcmeError::InsecureUrl(cut(text))),
    }
}

/// One run of the protocol against one CA.
struct Session<'a> {
    client: &'a reqwest::Client,
    account: Account,
    nonce: Option<String>,
    new_nonce: Url,
    allow_http: bool,
    deadline: Instant,
}

impl Session<'_> {
    fn url(&self, text: &str) -> Result<Url, AcmeError> {
        checked(text, self.allow_http)
    }

    /// The time one request may take: [`REQUEST_TIMEOUT`], or less when the deadline is nearer.
    fn timeout(&self) -> Result<Duration, AcmeError> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(AcmeError::Timeout);
        }
        Ok(left.min(REQUEST_TIMEOUT))
    }

    async fn fresh_nonce(&mut self) -> Result<String, AcmeError> {
        let response = self.client.head(self.new_nonce.clone()).timeout(self.timeout()?).send().await.map_err(network)?;
        nonce_of(&response).ok_or_else(|| protocol("newNonce gave no Replay-Nonce"))
    }

    /// A signed POST. `payload` `None` is POST-as-GET. A reply of `badNonce` is tried once more
    /// with the nonce it carried, as RFC 8555 §6.5 expects a client to; any other error status
    /// becomes [`AcmeError::Rejected`].
    async fn post(&mut self, url: &Url, payload: Option<&Value>, accept: &str) -> Result<Reply, AcmeError> {
        let mut retried = false;
        loop {
            let nonce = match self.nonce.take() {
                Some(nonce) => nonce,
                None => self.fresh_nonce().await?,
            };
            let body = self.account.sign(url.as_str(), &nonce, payload);
            let response = self
                .client
                .post(url.clone())
                .header("content-type", "application/jose+json")
                .header("accept", accept)
                .timeout(self.timeout()?)
                .body(body)
                .send()
                .await
                .map_err(network)?;
            self.nonce = nonce_of(&response);
            let reply = read(response).await?;
            if (200..300).contains(&reply.status) {
                return Ok(reply);
            }
            let problem = reply.json().unwrap_or(Value::Null);
            if problem["type"] == "urn:ietf:params:acme:error:badNonce" && !retried && self.nonce.is_some() {
                retried = true;
                continue;
            }
            return Err(rejected(reply.status, &problem));
        }
    }

    async fn post_json(&mut self, url: &Url, payload: Option<&Value>) -> Result<(Reply, Value), AcmeError> {
        let reply = self.post(url, payload, "application/json").await?;
        let doc = reply.json()?;
        Ok((reply, doc))
    }

    /// Asks for an authorization or order until its status is one of `done` or `invalid`, waiting
    /// between asks as the CA says (bounded). Returns the last reply's status and document.
    async fn poll(&mut self, url: &Url, done: &[&str]) -> Result<(u16, Value), AcmeError> {
        for _ in 0..MAX_POLLS {
            let (reply, doc) = self.post_json(url, None).await?;
            let status = doc["status"].as_str().unwrap_or_default();
            if done.contains(&status) || status == "invalid" {
                return Ok((reply.status, doc));
            }
            if !matches!(status, "pending" | "processing" | "ready") {
                return Err(AcmeError::Rejected { status: reply.status, kind: String::new(), detail: format!("status {}", cut(status)) });
            }
            let wait = reply.retry_after.map_or(POLL_DEFAULT, |w| w.clamp(POLL_MIN, POLL_MAX));
            let left = self.deadline.saturating_duration_since(Instant::now());
            if wait >= left {
                return Err(AcmeError::Timeout);
            }
            tokio::time::sleep(wait).await;
        }
        Err(AcmeError::Timeout)
    }
}

/// A document that turned `invalid`: the error it carries, else a plain refusal.
fn invalid(status: u16, doc: &Value, what: &str) -> AcmeError {
    match doc.get("error") {
        Some(problem) if problem.is_object() => rejected(status, problem),
        _ => AcmeError::Rejected { status, kind: String::new(), detail: format!("the {what} is invalid") },
    }
}

/// A PEM chain as DER, in order. Anything between the blocks is ignored.
fn pem_chain(text: &str) -> Result<Vec<Vec<u8>>, AcmeError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut chain = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let end = after.find(END).ok_or_else(|| protocol("a certificate block with no end"))?;
        let b64: String = after[..end].chars().filter(|c| !c.is_ascii_whitespace()).collect();
        chain.push(STANDARD.decode(b64).map_err(|_| protocol("a certificate that is not base64"))?);
        if chain.len() > MAX_CHAIN {
            return Err(protocol("a chain of too many certificates"));
        }
        rest = &after[end + END.len()..];
    }
    if chain.is_empty() {
        return Err(protocol("no certificate in the reply"));
    }
    Ok(chain)
}

/// A URL the directory named, checked as [`run`] checks them: `https` with an `https` directory.
fn checked_for(directory: &Directory, text: &str) -> Result<Url, AcmeError> {
    match directory.0.scheme() {
        "https" => checked(text, false),
        "http" => checked(text, true),
        _ => Err(AcmeError::InsecureUrl(cut(directory.0.as_str()))),
    }
}

/// Gets a certificate for `name` from the CA at `directory`, proving the name with TLS-ALPN-01.
///
/// The account is `account_key`'s: registered if new, found again if not (`newAccount` answers
/// both). Its terms of service are agreed to — the caller asks the person first. `contact` is an
/// email address, with or without `mailto:`. The certificate is for `cert_key`, which also signs
/// the challenge certificate. While the CA validates, the challenge certificate sits in
/// `challenges` under `name`; it is taken out however this ends.
///
/// Every request has its own timeout, and the whole of it `deadline`.
#[allow(clippy::too_many_arguments)]
pub async fn obtain(
    client: &reqwest::Client,
    directory: &Directory,
    account_key: &SigningKey,
    contact: Option<&str>,
    name: &str,
    cert_key: &SigningKey,
    challenges: &Challenges,
    deadline: Duration,
) -> Result<Issued, AcmeError> {
    obtain_replacing(client, directory, account_key, contact, name, cert_key, challenges, deadline, None).await
}

/// [`obtain`], naming the certificate this one replaces (its ARI [`cert_id`]) in the order, as
/// RFC 9773 §5 asks of a renewal. A CA that says that certificate was already replaced gets the
/// order again without it.
#[allow(clippy::too_many_arguments)]
pub async fn obtain_replacing(
    client: &reqwest::Client,
    directory: &Directory,
    account_key: &SigningKey,
    contact: Option<&str>,
    name: &str,
    cert_key: &SigningKey,
    challenges: &Challenges,
    deadline: Duration,
    replaces: Option<&str>,
) -> Result<Issued, AcmeError> {
    let name = dns_name(name)?;
    let until = Instant::now() + deadline;
    // Dropping the run at the deadline drops its `Placed` too, which takes the challenge out.
    let attempt = |replaces| run(client, directory, account_key, contact, &name, cert_key, challenges, until, replaces);
    let both = async {
        match attempt(replaces).await {
            Err(AcmeError::Rejected { kind, .. }) if replaces.is_some() && kind.ends_with(":alreadyReplaced") => attempt(None).await,
            other => other,
        }
    };
    match tokio::time::timeout_at(until, both).await {
        Ok(result) => result,
        Err(_) => Err(AcmeError::Timeout),
    }
}

#[allow(clippy::too_many_arguments)]
async fn run(
    client: &reqwest::Client,
    directory: &Directory,
    account_key: &SigningKey,
    contact: Option<&str>,
    name: &str,
    cert_key: &SigningKey,
    challenges: &Challenges,
    deadline: Instant,
    replaces: Option<&str>,
) -> Result<Issued, AcmeError> {
    let allow_http = match directory.0.scheme() {
        "https" => false,
        "http" => true,
        _ => return Err(AcmeError::InsecureUrl(cut(directory.0.as_str()))),
    };
    let left = deadline.saturating_duration_since(Instant::now()).min(REQUEST_TIMEOUT);
    let response = client.get(directory.0.clone()).header("accept", "application/json").timeout(left).send().await.map_err(network)?;
    let reply = read(response).await?;
    if reply.status != 200 {
        return Err(AcmeError::Rejected { status: reply.status, kind: String::new(), detail: "the directory did not answer".into() });
    }
    let index = reply.json()?;
    let entry = |key: &str| index[key].as_str().map(str::to_string).ok_or_else(|| protocol(format!("the directory has no {key}")));
    let new_nonce = checked(&entry("newNonce")?, allow_http)?;
    let new_account = checked(&entry("newAccount")?, allow_http)?;
    let new_order = checked(&entry("newOrder")?, allow_http)?;
    let mut session = Session { client, account: Account::new(account_key.clone()), nonce: None, new_nonce, allow_http, deadline };

    // The account (§7.3).
    let mut account = json!({ "termsOfServiceAgreed": true });
    if let Some(contact) = contact {
        let contact = if contact.starts_with("mailto:") { contact.to_string() } else { format!("mailto:{contact}") };
        account["contact"] = json!([contact]);
    }
    let (reply, doc) = session.post_json(&new_account, Some(&account)).await?;
    if doc["status"].as_str().is_some_and(|s| s != "valid") {
        return Err(AcmeError::Rejected { status: reply.status, kind: String::new(), detail: "the account is not valid".into() });
    }
    let kid = reply.location.ok_or_else(|| protocol("newAccount gave no account URL"))?;
    session.url(&kid)?;
    session.account.set_kid(kid);

    // The order (§7.4).
    let mut request = json!({ "identifiers": [{ "type": "dns", "value": name }] });
    if let Some(replaces) = replaces {
        request["replaces"] = json!(replaces);
    }
    let (reply, order) = session.post_json(&new_order, Some(&request)).await?;
    let order_url = session.url(&reply.location.ok_or_else(|| protocol("newOrder gave no order URL"))?)?;
    if order["status"] == "invalid" {
        return Err(invalid(reply.status, &order, "order"));
    }
    let finalize = session.url(order["finalize"].as_str().ok_or_else(|| protocol("the order has no finalize URL"))?)?;
    let authorizations: Vec<String> = order["authorizations"]
        .as_array()
        .map(|a| a.iter().filter_map(|u| u.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    if authorizations.is_empty() {
        return Err(protocol("the order has no authorizations"));
    }

    // Each authorization (§7.5). A CA may still hold a valid one from an earlier order.
    for authz in authorizations {
        let authz = session.url(&authz)?;
        let (status, doc) = session.post_json(&authz, None).await.map(|(r, d)| (r.status, d))?;
        if doc["identifier"]["value"].as_str().map(str::to_ascii_lowercase).as_deref() != Some(name) {
            return Err(protocol("an authorization for another name"));
        }
        match doc["status"].as_str().unwrap_or_default() {
            "valid" => continue,
            "pending" => {}
            other => return Err(AcmeError::Rejected { status, kind: String::new(), detail: format!("the authorization is {}", cut(other)) }),
        }
        let challenge = doc["challenges"]
            .as_array()
            .and_then(|all| all.iter().find(|c| c["type"] == "tls-alpn-01"))
            .ok_or(AcmeError::NoChallenge)?;
        let token = challenge["token"].as_str().unwrap_or_default();
        // RFC 8555 §8.1: a token is base64url. Anything else is not put into a certificate.
        if token.is_empty() || token.len() > 256 || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(protocol("a challenge token that is not base64url"));
        }
        let challenge_url = session.url(challenge["url"].as_str().ok_or_else(|| protocol("a challenge with no URL"))?)?;
        let digest: [u8; 32] = Sha256::digest(session.account.key_authorization(token).as_bytes()).into();
        let placed = challenges.put(name, challenge_cert_der(name, &digest, cert_key), cert_key.clone());
        // "Ready, look now" (§7.5.1).
        session.post_json(&challenge_url, Some(&json!({}))).await?;
        let (status, doc) = session.poll(&authz, &["valid"]).await?;
        drop(placed);
        if doc["status"] != "valid" {
            // The reason is on the challenge; the authorization only says it failed.
            let failed = doc["challenges"].as_array().and_then(|all| all.iter().find(|c| c["type"] == "tls-alpn-01" && c.get("error").is_some()));
            return Err(match failed {
                Some(c) => invalid(status, c, "challenge"),
                None => invalid(status, &doc, "authorization"),
            });
        }
    }

    // Finalize (§7.4) once the order is ready, then wait for the certificate.
    let (status, order) = session.poll(&order_url, &["ready", "valid"]).await?;
    if order["status"] == "invalid" {
        return Err(invalid(status, &order, "order"));
    }
    let mut order = order;
    if order["status"] == "ready" {
        let csr = URL_SAFE_NO_PAD.encode(csr_der(name, cert_key));
        let (_, finalized) = session.post_json(&finalize, Some(&json!({ "csr": csr }))).await?;
        order = finalized;
        if order["status"] != "valid" {
            let (status, polled) = session.poll(&order_url, &["valid"]).await?;
            if polled["status"] != "valid" {
                return Err(invalid(status, &polled, "order"));
            }
            order = polled;
        }
    }
    let certificate = session.url(order["certificate"].as_str().ok_or_else(|| protocol("a valid order with no certificate URL"))?)?;
    let reply = session.post(&certificate, None, "application/pem-certificate-chain").await?;
    let text = String::from_utf8(reply.body).map_err(|_| protocol("a certificate chain that is not text"))?;
    let chain_der = pem_chain(&text)?;
    let leaf = &chain_der[0];
    // The leaf must be for the key the CSR named; a CA that answers with another is not believed.
    if der::cert_spki(leaf) != Some(der::spki(cert_key).as_slice()) {
        return Err(protocol("the certificate is not for this key"));
    }
    let not_after_unix = not_after(leaf).ok_or_else(|| protocol("a certificate whose expiry does not read"))?;
    Ok(Issued { chain_der, not_after_unix })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked() {
        assert_eq!(dns_name("Deck.Example.COM").unwrap(), "deck.example.com");
        for bad in ["", "*.example.com", "a..b", "-a.b", "a-.b", "a_b.c", "example.com.", "é.com", &"a".repeat(64)] {
            assert!(dns_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn alpn_must_be_acme_alone() {
        let one: [&[u8]; 1] = [ACME_TLS_ALPN];
        assert!(resolver_alpn_is_acme(Some(one.iter().copied())));
        let two: [&[u8]; 2] = [ACME_TLS_ALPN, b"http/1.1"];
        assert!(!resolver_alpn_is_acme(Some(two.iter().copied())));
        let other: [&[u8]; 1] = [b"h2"];
        assert!(!resolver_alpn_is_acme(Some(other.iter().copied())));
        let none: [&[u8]; 0] = [];
        assert!(!resolver_alpn_is_acme(Some(none.iter().copied())));
        assert!(!resolver_alpn_is_acme(None::<std::iter::Empty<&[u8]>>));
    }

    #[test]
    fn an_https_directory_leads_only_to_https() {
        assert!(checked("https://ca.test/x", false).is_ok());
        assert_eq!(checked("http://ca.test/x", false).unwrap_err().code(), "insecure_url");
        assert!(checked("http://127.0.0.1:1/x", true).is_ok());
        assert_eq!(checked("ftp://ca.test/x", true).unwrap_err().code(), "insecure_url");
        assert_eq!(checked("not a url", true).unwrap_err().code(), "protocol");
    }

    #[test]
    fn pem_reads_in_order() {
        let pem = format!(
            "junk\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode([1, 2, 3]),
            STANDARD.encode([4, 5])
        );
        assert_eq!(pem_chain(&pem).unwrap(), vec![vec![1, 2, 3], vec![4, 5]]);
        assert!(pem_chain("nothing").is_err());
        assert!(pem_chain("-----BEGIN CERTIFICATE-----\nAAAA").is_err());
    }

    #[test]
    fn errors_have_codes() {
        let limited = AcmeError::Rejected { status: 429, kind: "urn:ietf:params:acme:error:rateLimited".into(), detail: String::new() };
        assert_eq!(limited.code(), "rate_limited");
        assert_eq!(AcmeError::Timeout.code(), "timeout");
    }
}

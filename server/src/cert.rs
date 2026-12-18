//! The relay's certificate for its own name — and only that name.
//!
//! The relay ends TLS for exactly one name: its own, where host tunnels and share guests come in by
//! WebSocket. Every service name's TLS goes through to its host unread (`serve::web`); this resolver
//! answers no other name, so even a bug in routing cannot make the relay a service's TLS end.
//!
//! The certificate comes from ACME (TLS-ALPN-01, answered on the relay's own listener: a validation
//! for the own name with ALPN `acme-tls/1` gets the challenge certificate) or from the operator's
//! files. ACME keys and the chain are kept in one directory, owner-only. Renewal is
//! `ari_acme::keep_renewed`: when the CA's renewal information (ARI) says, or at about two-thirds
//! of the certificate's lifetime; a failure is retried after 10 minutes, doubling up to 6 hours,
//! while the current certificate stays in use. Each step is logged and written to `status.json`
//! beside the chain, which `ari-relay check` reads.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use p256::ecdsa::SigningKey;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::watch;

use crate::config::{create_private, Certificate};
use crate::log;

/// The TLS provider of everything the relay speaks TLS for — its own name, and its ACME client:
/// aws-lc-rs, whose key exchange offers the hybrid post-quantum group X25519MLKEM768 first
/// (rustls's `prefer-post-quantum`), then X25519, P-256 and P-384. TLS 1.3 and 1.2, as before.
pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Makes [`tls_provider`] the process's default, once: what reqwest's client takes (its rustls
/// backend is built without a provider of its own). `main` calls it first; the ACME client again.
pub fn install_tls_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

const FILES_CHECK: Duration = Duration::from_secs(10 * 60);
/// Fewer days than this left on the certificate in use, and a failed renewal is logged as an error.
const URGENT_DAYS: i64 = 7;

/// The relay's certificate, and the ACME challenge while one is answered.
pub struct Resolver {
    name: String,
    current: RwLock<Option<Arc<CertifiedKey>>>,
    challenges: Arc<ari_acme::Challenges>,
    ready: watch::Sender<bool>,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Resolver").field("name", &self.name).field("ready", &*self.ready.borrow()).finish()
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // The own name only. `serve` sends nothing else here; this holds even if it did.
        if !hello.server_name().is_some_and(|n| n.eq_ignore_ascii_case(&self.name)) {
            return None;
        }
        if ari_acme::resolver_alpn_is_acme(hello.alpn()) {
            let (der, key) = self.challenges.get(&self.name)?;
            return sec1(vec![der], &key);
        }
        self.current.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

fn sec1(chain: Vec<Vec<u8>>, key: &SigningKey) -> Option<Arc<CertifiedKey>> {
    let der = PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(ari_acme::key_der(key)));
    let signer = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&der).ok()?;
    Some(Arc::new(CertifiedKey::new(chain.into_iter().map(CertificateDer::from).collect(), signer)))
}

impl Resolver {
    pub fn new(name: &str) -> Arc<Resolver> {
        Arc::new(Resolver { name: name.to_string(), current: RwLock::new(None), challenges: ari_acme::Challenges::new(), ready: watch::channel(false).0 })
    }

    fn set(&self, certified: Arc<CertifiedKey>) {
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Some(certified);
        self.ready.send_replace(true);
    }

    /// Whether a certificate is in place (guests and tunnels can come in).
    pub fn ready(&self) -> watch::Receiver<bool> {
        self.ready.subscribe()
    }

    /// The TLS acceptor of the own name: HTTP/1.1 for the WebSocket, `acme-tls/1` for validations.
    pub fn acceptor(self: &Arc<Self>) -> tokio_rustls::TlsAcceptor {
        let mut config = rustls::ServerConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .expect("the provider's default versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        config.alpn_protocols = vec![b"http/1.1".to_vec(), ari_acme::ACME_TLS_ALPN.to_vec()];
        tokio_rustls::TlsAcceptor::from(Arc::new(config))
    }
}

fn now_s() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// The certificate from the operator's files: the chain and its key, read and checked.
fn from_files(chain: &Path, key: &Path) -> Result<(Arc<CertifiedKey>, i64), String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(chain)
        .map_err(|e| format!("{}: {e}", chain.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", chain.display()))?;
    let leaf = certs.first().ok_or_else(|| format!("{}: no certificate", chain.display()))?;
    let not_after = ari_acme::not_after(leaf).ok_or_else(|| format!("{}: the certificate cannot be read", chain.display()))?;
    crate::config::check_private(key)?;
    let der = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&der).map_err(|e| format!("{}: {e}", key.display()))?;
    let certified = CertifiedKey::new(certs, signer);
    certified.keys_match().map_err(|e| format!("{} and {}: {e}", chain.display(), key.display()))?;
    Ok((Arc::new(certified), not_after))
}

fn modified(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// A P-256 key kept in `path` (hex of the scalar, owner-only), made the first time.
fn stored_key(path: &Path) -> Result<SigningKey, String> {
    if path.exists() {
        crate::config::check_private(path)?;
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let bytes = crate::config::decode_hex32(text.trim()).ok_or_else(|| format!("{}: not a key", path.display()))?;
        return SigningKey::from_slice(&bytes).map_err(|_| format!("{}: not a key", path.display()));
    }
    let key = loop {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
        if let Ok(key) = SigningKey::from_slice(&bytes) {
            break key;
        }
    };
    let mut file = create_private(path).map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(crate::config::hex(&key.to_bytes()).as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(key)
}

fn pem(chain: &[Vec<u8>]) -> String {
    use base64::Engine;
    let mut out = String::new();
    for der in chain {
        out.push_str("-----BEGIN CERTIFICATE-----\n");
        let text = base64::engine::general_purpose::STANDARD.encode(der);
        for line in text.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap_or_default());
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
    }
    out
}

/// Sets up the certificate: the operator's files read now (a failure stops the start), or the ACME
/// directory's keys made or read now and the chain kept from before put in place. Returns the
/// resolver and the task that keeps it current.
pub fn start(name: &str, how: &Certificate) -> Result<(Arc<Resolver>, tokio::task::JoinHandle<()>), String> {
    let resolver = Resolver::new(name);
    match how.clone() {
        Certificate::Files { chain, key } => {
            let (certified, not_after) = from_files(&chain, &key)?;
            resolver.set(certified);
            log!("certificate for {name}: from {}, valid until {}", chain.display(), log::timestamp(UNIX_EPOCH + Duration::from_secs(not_after.max(0) as u64)));
            let task = tokio::spawn(watch_files(Arc::clone(&resolver), chain, key));
            Ok((resolver, task))
        }
        Certificate::Acme { directory, contact, dir, ca } => {
            let url = url::Url::parse(&directory).map_err(|e| format!("certificate.acme.directory: {e}"))?;
            if url.scheme() != "https" {
                log!("certificate for {name}: the ACME directory is not https ({directory}) — for tests only");
            }
            fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
            }
            let account = stored_key(&dir.join("account.key"))?;
            let key = stored_key(&dir.join("certificate.key"))?;
            let chain_file = dir.join("certificate.pem");
            let mut leaf = None;
            if chain_file.exists() {
                if let Ok(certs) = CertificateDer::pem_file_iter(&chain_file).and_then(|i| i.collect::<Result<Vec<_>, _>>()) {
                    let chain: Vec<Vec<u8>> = certs.iter().map(|c| c.to_vec()).collect();
                    let leaf_after = chain.first().and_then(|c| ari_acme::not_after(c)).unwrap_or(0);
                    if leaf_after > now_s() {
                        let first = chain.first().cloned();
                        if let Some(certified) = sec1(chain, &key) {
                            resolver.set(certified);
                            leaf = first;
                        }
                    }
                }
            }
            let roots = match &ca {
                Some(path) => {
                    let pem = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
                    let roots = reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| format!("{}: {e}", path.display()))?;
                    log!("certificate for {name}: also trusting {} for the ACME directory", path.display());
                    roots
                }
                None => Vec::new(),
            };
            let task = tokio::spawn(keep(Arc::clone(&resolver), ari_acme::Directory(url), contact, roots, account, key, chain_file, leaf));
            Ok((resolver, task))
        }
    }
}

async fn watch_files(resolver: Arc<Resolver>, chain: PathBuf, key: PathBuf) {
    let mut seen = (modified(&chain), modified(&key));
    loop {
        tokio::time::sleep(FILES_CHECK).await;
        let now = (modified(&chain), modified(&key));
        if now == seen {
            continue;
        }
        seen = now;
        match from_files(&chain, &key) {
            Ok((certified, _)) => {
                resolver.set(certified);
                log!("certificate for {}: read again from {}", resolver.name, chain.display());
            }
            Err(e) => log!("certificate for {}: the changed files are not taken: {e}", resolver.name),
        }
    }
}

/// What `status.json` holds: the certificate in use and the last renewal, for monitoring.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Status {
    pub name: String,
    /// When the certificate in use ends (Unix seconds); none when there is none.
    pub not_after: Option<i64>,
    /// When the next renewal is due, and why then (`ari`, `lifetime`, `missing`).
    pub next_renewal: Option<i64>,
    pub basis: Option<String>,
    pub last_attempt: Option<i64>,
    /// `issued` or `failed`.
    pub last_result: Option<String>,
    pub last_error: Option<String>,
    /// Failed attempts in a row.
    pub failures: u32,
    pub updated: i64,
}

/// The status file beside the chain.
pub fn status_file(acme_dir: &Path) -> PathBuf {
    acme_dir.join("status.json")
}

/// Reads the status file, if there is one that reads.
pub fn read_status(acme_dir: &Path) -> Option<Status> {
    serde_json::from_slice(&fs::read(status_file(acme_dir)).ok()?).ok()
}

fn write_status(file: &Path, status: &Status) {
    let new = file.with_extension("json.new");
    let _ = fs::remove_file(&new);
    let written = serde_json::to_vec_pretty(status)
        .map_err(std::io::Error::other)
        .and_then(|text| create_private(&new).and_then(|mut f| f.write_all(&text)))
        .and_then(|_| fs::rename(&new, file));
    if let Err(e) = written {
        log!("certificate for {}: the status file is not written: {e}", status.name);
    }
}

fn when(unix: i64) -> String {
    log::timestamp(UNIX_EPOCH + Duration::from_secs(unix.max(0) as u64))
}

#[allow(clippy::too_many_arguments)]
async fn keep(resolver: Arc<Resolver>, directory: ari_acme::Directory, contact: Option<String>, roots: Vec<reqwest::Certificate>, account: SigningKey, key: SigningKey, chain_file: PathBuf, leaf: Option<Vec<u8>>) {
    install_tls_provider();
    let mut builder = reqwest::Client::builder().user_agent(concat!("ari-relay/", env!("CARGO_PKG_VERSION"))).timeout(Duration::from_secs(30));
    for root in roots {
        builder = builder.add_root_certificate(root);
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            log!("ERROR certificate for {}: no HTTP client: {e}", resolver.name);
            return;
        }
    };
    let status_path = chain_file.with_file_name("status.json");
    let mut status = Status {
        name: resolver.name.clone(),
        not_after: leaf.as_deref().and_then(ari_acme::not_after),
        ..read_status(chain_file.parent().unwrap_or(Path::new("."))).unwrap_or_default()
    };
    status.name = resolver.name.clone();
    let name = resolver.name.clone();
    let challenges = Arc::clone(&resolver.challenges);
    let cert_key = key.clone();
    let asking = directory.0.to_string();
    let on = move |event: ari_acme::Event| {
        let now = now_s();
        status.updated = now;
        match event {
            ari_acme::Event::Scheduled { at, basis, not_after } => {
                status.next_renewal = Some(at);
                status.basis = Some(basis.as_str().to_string());
                status.not_after = not_after;
                log!("certificate for {}: valid until {}, renewal at {} ({})", resolver.name, not_after.map_or("-".into(), when), when(at), basis.as_str());
            }
            ari_acme::Event::Asking => {
                status.last_attempt = Some(now);
                log!("certificate for {}: asking {asking}", resolver.name);
            }
            ari_acme::Event::Issued(issued) => {
                let _ = fs::remove_file(chain_file.with_extension("pem.new"));
                let written = create_private(&chain_file.with_extension("pem.new"))
                    .and_then(|mut f| f.write_all(pem(&issued.chain_der).as_bytes()))
                    .and_then(|_| fs::rename(chain_file.with_extension("pem.new"), &chain_file));
                if let Err(e) = written {
                    log!("WARNING certificate for {}: issued, but not kept on disk: {e}", resolver.name);
                }
                if let Some(certified) = sec1(issued.chain_der, &key) {
                    resolver.set(certified);
                }
                status.not_after = Some(issued.not_after_unix);
                status.last_result = Some("issued".into());
                status.last_error = None;
                status.failures = 0;
                log!("certificate for {}: issued, valid until {}", resolver.name, when(issued.not_after_unix));
            }
            ari_acme::Event::Failed { error, failures, retry_at, not_after } => {
                status.last_result = Some("failed".into());
                status.last_error = Some(format!("{}: {error}", error.code()));
                status.failures = failures;
                status.next_renewal = Some(retry_at);
                let level = if not_after.is_none_or(|end| end - now < URGENT_DAYS * 86_400) { "ERROR" } else { "WARNING" };
                let left = match not_after {
                    Some(end) if end > now => format!("the certificate in use ends {}", when(end)),
                    Some(_) => "the certificate has expired: tunnels and guests cannot come in".into(),
                    None => "there is no certificate yet: tunnels and guests cannot come in".into(),
                };
                log!("{level} certificate for {}: not issued ({}), {failures} in a row: {error}; {left}; next try {}", resolver.name, error.code(), when(retry_at));
            }
        }
        write_status(&status_path, &status);
    };
    ari_acme::keep_renewed(client, directory, account, contact, name, cert_key, challenges, leaf, ari_acme::Timing::default(), on).await;
}

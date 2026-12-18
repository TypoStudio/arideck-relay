//! The relay's config file, its key file, and the checks both pass before the relay starts.
//!
//! The config holds no secret: grants are kept as the SHA-256 of their code, and trusted hosts as
//! public keys. The one secret is the relay's private key, in its own file, which must be readable by
//! its owner only.

use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ari_relay_proto::frame::{valid_label, LABELS_MAX};
use ari_relay_proto::mux;
use ari_relay_proto::noise::{Keypair, KEY_LEN};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Where browsers, guests and host tunnels come in; `0.0.0.0:443` in production.
    pub listen: SocketAddr,
    /// The relay's own name (`relay.example.com`): where host tunnels and share guests connect, by
    /// TLS and a WebSocket. The relay holds a certificate for this name, and for no other: every
    /// other name's TLS goes through unread.
    pub name: String,
    /// Where the certificate for `name` comes from.
    #[serde(default)]
    pub certificate: Certificate,
    /// The names' tail: a web guest's server name is `<label>.<suffix>`.
    pub suffix: String,
    pub key_file: PathBuf,
    /// Where label bindings are kept across restarts.
    pub state_file: PathBuf,
    #[serde(default)]
    pub grants: Vec<Grant>,
    /// Host keys (base64url, no padding) that may claim any label no other key holds.
    #[serde(default)]
    pub trusted_hosts: Vec<String>,
    /// Labels no host may register, besides the relay's own (`www`, `store`: names the operator
    /// keeps for its own site under the same suffix). A label already bound keeps its binding.
    #[serde(default)]
    pub reserved_labels: Vec<String>,
    /// LOCAL TRIALS ONLY: every host key is trusted, as if it were in `trusted_hosts` (a label
    /// already bound stays its key's). Refused unless the relay's own name and the suffix are under
    /// `.localhost`, names no real relay can have a certificate for (`relay/dev`).
    #[serde(default)]
    pub dev_trust_every_host: bool,
    #[serde(default)]
    pub limits: Limits,
    /// What each host key's guests may move through the relay, and how many names a key may hold.
    #[serde(default)]
    pub usage: UsageConfig,
}

/// The monthly transfer cap and the names per host key.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct UsageConfig {
    /// Where the bytes per host, name and day are kept; beside `state_file` (`usage.json`) when not set.
    pub file: Option<PathBuf>,
    /// GB (10^9 bytes, both ways together) one host key's guests may move in a UTC calendar month,
    /// over all its names. 0: no cap.
    pub monthly_cap_gb: f64,
    /// Names one host key may hold. 0: no limit.
    pub names_per_host: usize,
    /// Per host key (base64url): its own cap or names, in place of the ones above.
    pub hosts: std::collections::BTreeMap<String, HostUsage>,
}

impl Default for UsageConfig {
    fn default() -> UsageConfig {
        UsageConfig { file: None, monthly_cap_gb: DEFAULT_MONTHLY_CAP_GB, names_per_host: DEFAULT_NAMES_PER_HOST, hosts: Default::default() }
    }
}

pub const DEFAULT_MONTHLY_CAP_GB: f64 = 10.0;
pub const DEFAULT_NAMES_PER_HOST: usize = 10;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostUsage {
    /// 0: no cap for this key.
    #[serde(default)]
    pub monthly_cap_gb: Option<f64>,
    /// 0: no limit for this key.
    #[serde(default)]
    pub names: Option<usize>,
}

/// Names per host key, as checked: `None` is no limit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NameLimits {
    pub default: Option<usize>,
    pub hosts: std::collections::HashMap<[u8; KEY_LEN], Option<usize>>,
}

impl NameLimits {
    pub fn of(&self, host: &[u8; KEY_LEN]) -> Option<usize> {
        self.hosts.get(host).copied().unwrap_or(self.default)
    }
}

fn cap_bytes(gb: f64) -> Option<u64> {
    (gb > 0.0).then_some((gb * 1e9) as u64)
}

/// The certificate for the relay's own name.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum Certificate {
    /// Obtained and renewed by the relay itself (ACME TLS-ALPN-01 on its own `listen`). Its keys and
    /// the chain are kept in `dir` (relative: from the config file's directory), owner-only.
    Acme {
        #[serde(default = "lets_encrypt")]
        directory: String,
        #[serde(default)]
        contact: Option<String>,
        #[serde(default = "acme_dir")]
        dir: PathBuf,
        /// A PEM file of roots the relay also trusts for the directory's own HTTPS: a local test CA
        /// (Pebble). Not needed for Let's Encrypt.
        #[serde(default)]
        ca: Option<PathBuf>,
    },
    /// The operator's own: a PEM chain and a PEM private key, read again when they change.
    Files { chain: PathBuf, key: PathBuf },
}

impl Default for Certificate {
    fn default() -> Certificate {
        Certificate::Acme { directory: lets_encrypt(), contact: None, dir: acme_dir(), ca: None }
    }
}

pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";

fn lets_encrypt() -> String {
    LETS_ENCRYPT.to_string()
}

fn acme_dir() -> PathBuf {
    PathBuf::from("acme")
}

/// The operator's leave for one label: whoever brings the code first gets it.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub label: String,
    /// Hex of SHA-256 of the code's bytes (the code as `ari-relay code` printed it).
    pub code_sha256: String,
}

/// Every bound of the relay. Times are in milliseconds so tests can make them short.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// The first byte and a ClientHello; on the own name, its TLS, the WebSocket upgrade and the
    /// preamble inside; a share guest's handshake.
    pub handshake_ms: u64,
    /// A ClientHello's bytes, record headers included.
    pub hello_max: usize,
    /// A host tunnel's handshake and its `REGISTER`.
    pub tunnel_handshake_ms: u64,
    /// Connections whose way is not known yet, in all and from one address.
    pub pending_total: usize,
    pub pending_per_ip: usize,
    /// Guests routed to a host, from one address and to one label.
    pub guests_per_ip: usize,
    pub guests_per_label: usize,
    /// Host tunnels at once.
    pub tunnels: usize,
    /// Labels one tunnel may register.
    pub labels_per_tunnel: usize,
    /// Tunnel attempts from one address in a minute.
    pub registrations_per_minute: u32,
    /// A guest stream with no byte either way for this long is closed.
    pub idle_ms: u64,
    /// The tunnel's keep-alive: a `PING` after this much silence, and the end after `dead_ms`.
    pub ping_ms: u64,
    pub dead_ms: u64,
    /// How often bytes per label are logged.
    pub traffic_log_ms: u64,
    /// How often counted bytes go into the usage file (and so how far a host may pass its cap).
    pub usage_flush_ms: u64,
}

impl Default for Limits {
    fn default() -> Limits {
        let mux = mux::Config::default();
        Limits {
            handshake_ms: 10_000,
            hello_max: crate::hello::HELLO_MAX,
            tunnel_handshake_ms: 10_000,
            pending_total: 4096,
            pending_per_ip: 16,
            guests_per_ip: 64,
            guests_per_label: 512,
            tunnels: 1000,
            labels_per_tunnel: LABELS_MAX,
            registrations_per_minute: 10,
            idle_ms: 10 * 60 * 1000,
            ping_ms: mux.ping_every.as_millis() as u64,
            dead_ms: mux.dead_after.as_millis() as u64,
            traffic_log_ms: 5 * 60 * 1000,
            usage_flush_ms: 60 * 1000,
        }
    }
}

impl Limits {
    pub fn handshake(&self) -> Duration {
        Duration::from_millis(self.handshake_ms)
    }
    pub fn tunnel_handshake(&self) -> Duration {
        Duration::from_millis(self.tunnel_handshake_ms)
    }
    pub fn idle(&self) -> Duration {
        Duration::from_millis(self.idle_ms)
    }
    pub fn traffic_log(&self) -> Duration {
        Duration::from_millis(self.traffic_log_ms)
    }
    pub fn usage_flush(&self) -> Duration {
        Duration::from_millis(self.usage_flush_ms)
    }

    /// The tunnel's multiplexer. The window stays the protocol's (both ends must agree on it and
    /// nothing negotiates it); a tunnel's streams are bounded by the per-label cap times its labels.
    pub fn mux(&self) -> mux::Config {
        mux::Config {
            max_streams: self.guests_per_label.saturating_mul(self.labels_per_tunnel),
            ping_every: Duration::from_millis(self.ping_ms),
            dead_after: Duration::from_millis(self.dead_ms),
            ..mux::Config::default()
        }
    }

    fn check(&self) -> Result<(), String> {
        let nonzero = [
            ("handshake_ms", self.handshake_ms as usize),
            ("tunnel_handshake_ms", self.tunnel_handshake_ms as usize),
            ("pending_total", self.pending_total),
            ("pending_per_ip", self.pending_per_ip),
            ("guests_per_ip", self.guests_per_ip),
            ("guests_per_label", self.guests_per_label),
            ("tunnels", self.tunnels),
            ("labels_per_tunnel", self.labels_per_tunnel),
            ("registrations_per_minute", self.registrations_per_minute as usize),
            ("idle_ms", self.idle_ms as usize),
            ("ping_ms", self.ping_ms as usize),
            ("dead_ms", self.dead_ms as usize),
            ("traffic_log_ms", self.traffic_log_ms as usize),
            ("usage_flush_ms", self.usage_flush_ms as usize),
        ];
        if let Some((name, _)) = nonzero.iter().find(|(_, v)| *v == 0) {
            return Err(format!("limits.{name} must be more than 0"));
        }
        if !(512..=64 * 1024).contains(&self.hello_max) {
            return Err("limits.hello_max must be 512–65536".into());
        }
        if self.labels_per_tunnel > LABELS_MAX {
            return Err(format!("limits.labels_per_tunnel can be at most {LABELS_MAX}"));
        }
        if self.dead_ms <= self.ping_ms {
            return Err("limits.dead_ms must be longer than limits.ping_ms".into());
        }
        Ok(())
    }
}

/// A config that passed its checks: the names in lower case, grants and trusted keys decoded.
#[derive(Clone, Debug)]
pub struct Checked {
    pub config: Config,
    /// The relay's own name.
    pub name: String,
    /// Labels no host may register: the relay's own name's, if it is under the suffix, and the
    /// config's `reserved_labels` (lower case).
    pub reserved: Vec<String>,
    pub suffix: String,
    pub grants: Vec<(String, [u8; 32])>,
    pub trusted: Vec<[u8; KEY_LEN]>,
    /// Where usage is kept.
    pub usage_file: PathBuf,
    pub caps: crate::usage::Caps,
    pub names: NameLimits,
}

impl Config {
    /// Reads a config file. Relative `key_file` and `state_file` paths are taken from the config
    /// file's own directory, so the relay reads the same files whatever directory it starts in.
    pub fn load(path: &Path) -> Result<Config, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut config = Config::parse(&text)?;
        if let Some(dir) = path.parent() {
            config.key_file = dir.join(&config.key_file);
            config.state_file = dir.join(&config.state_file);
            config.usage.file = config.usage.file.map(|f| dir.join(f));
            config.certificate = match config.certificate {
                Certificate::Acme { directory, contact, dir: acme, ca } => Certificate::Acme { directory, contact, dir: dir.join(acme), ca: ca.map(|c| dir.join(c)) },
                Certificate::Files { chain, key } => Certificate::Files { chain: dir.join(chain), key: dir.join(key) },
            };
        }
        Ok(config)
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        serde_json::from_str(text).map_err(|e| format!("config: {e}"))
    }

    /// Validates everything but the key file.
    pub fn check(self) -> Result<Checked, String> {
        let suffix = self.suffix.trim_end_matches('.').to_ascii_lowercase();
        if suffix.is_empty() || !suffix.split('.').all(dns_label) {
            return Err(format!("suffix {:?} is not a domain name", self.suffix));
        }
        let name = self.name.trim_end_matches('.').to_ascii_lowercase();
        if !name.contains('.') || !name.split('.').all(dns_label) {
            return Err(format!("name {:?} is not a domain name", self.name));
        }
        let mut reserved: Vec<String> = name.strip_suffix(&format!(".{suffix}")).filter(|l| !l.contains('.')).map(str::to_string).into_iter().collect();
        if name == suffix {
            return Err("name must not be the suffix itself".into());
        }
        for label in &self.reserved_labels {
            let label = label.to_ascii_lowercase();
            if !valid_label(&label) {
                return Err(format!("reserved label {label:?} is not a label ([a-z0-9-], 1–40, no '-' at either end)"));
            }
            if !reserved.contains(&label) {
                reserved.push(label);
            }
        }
        if let Certificate::Acme { directory, .. } = &self.certificate {
            if !(directory.starts_with("https://") || directory.starts_with("http://")) {
                return Err(format!("certificate.acme.directory {directory:?} is not a URL"));
            }
        }
        let mut grants = Vec::new();
        for grant in &self.grants {
            if !valid_label(&grant.label) {
                return Err(format!("grant label {:?} is not a label ([a-z0-9-], 1–40, no '-' at either end)", grant.label));
            }
            let hash = decode_hex32(&grant.code_sha256).ok_or_else(|| format!("grant {}: code_sha256 is not 64 hex digits", grant.label))?;
            if reserved.contains(&grant.label) {
                return Err(format!("grant {}: that label is reserved (the relay's own name or `reserved_labels`)", grant.label));
            }
            if grants.iter().any(|(l, _)| l == &grant.label) {
                return Err(format!("grant {}: twice", grant.label));
            }
            grants.push((grant.label.clone(), hash));
        }
        let mut trusted = Vec::new();
        for host in &self.trusted_hosts {
            trusted.push(decode_key(host).ok_or_else(|| format!("trusted host {host:?} is not a key (43 characters of base64url)"))?);
        }
        let local = |n: &str| n == "localhost" || n.ends_with(".localhost");
        if self.dev_trust_every_host && !(local(&name) && local(&suffix)) {
            return Err("dev_trust_every_host is for a local trial only: the name and the suffix must be under .localhost".into());
        }
        self.limits.check()?;
        let usage = &self.usage;
        let gb_ok = |gb: f64| gb.is_finite() && gb >= 0.0;
        if !gb_ok(usage.monthly_cap_gb) {
            return Err("usage.monthly_cap_gb must be 0 (no cap) or more".into());
        }
        let mut caps = crate::usage::Caps { default: cap_bytes(usage.monthly_cap_gb), hosts: Default::default() };
        let mut names = NameLimits { default: (usage.names_per_host > 0).then_some(usage.names_per_host), hosts: Default::default() };
        for (host, own) in &usage.hosts {
            let key = decode_key(host).ok_or_else(|| format!("usage.hosts {host:?} is not a key (43 characters of base64url)"))?;
            if let Some(gb) = own.monthly_cap_gb {
                if !gb_ok(gb) {
                    return Err(format!("usage.hosts {host}: monthly_cap_gb must be 0 (no cap) or more"));
                }
                caps.hosts.insert(host.clone(), cap_bytes(gb));
            }
            if let Some(n) = own.names {
                names.hosts.insert(key, (n > 0).then_some(n));
            }
        }
        let usage_file = usage.file.clone().unwrap_or_else(|| self.state_file.with_file_name("usage.json"));
        Ok(Checked { config: self, name, reserved, suffix, grants, trusted, usage_file, caps, names })
    }
}

fn dns_label(label: &str) -> bool {
    let b = label.as_bytes();
    !b.is_empty() && b.len() <= 63 && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-') && b[0] != b'-' && b[b.len() - 1] != b'-'
}

pub fn encode_key(key: &[u8; KEY_LEN]) -> String {
    URL_SAFE_NO_PAD.encode(key)
}

pub fn decode_key(text: &str) -> Option<[u8; KEY_LEN]> {
    if text.len() != 43 {
        return None;
    }
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn decode_hex32(text: &str) -> Option<[u8; 32]> {
    let text = text.as_bytes();
    if text.len() != 64 {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; 32];
    for (i, pair) in text.chunks(2).enumerate() {
        out[i] = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// The key file: the relay's static key pair. Hosts pin the public half.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFile {
    private: String,
    public: String,
}

/// Reads the key file. Refused when others may read it, when it does not parse, or when its public
/// half is not its private half's (a handshake against itself tells).
pub async fn load_key(path: &Path) -> Result<Keypair, String> {
    let shown = path.display();
    check_private(path)?;
    let text = fs::read_to_string(path).map_err(|e| format!("{shown}: {e}"))?;
    let file: KeyFile = serde_json::from_str(&text).map_err(|e| format!("{shown}: {e}"))?;
    let private = decode_key(&file.private).ok_or_else(|| format!("{shown}: the private key is not 43 characters of base64url"))?;
    let public = decode_key(&file.public).ok_or_else(|| format!("{shown}: the public key is not 43 characters of base64url"))?;
    let key = Keypair { private, public };
    if !key_is_whole(&key).await {
        return Err(format!("{shown}: the public key is not the private key's"));
    }
    Ok(key)
}

/// Whether a host that pins `key.public` completes a handshake with a relay holding `key.private`.
async fn key_is_whole(key: &Keypair) -> bool {
    use ari_relay_proto::noise::{host_connect, relay_accept_host};
    use tokio::io::AsyncReadExt;
    let (a, mut b) = tokio::io::duplex(4096);
    let relay = key.clone();
    let relay_side = async move {
        let mut pre = [0u8; 8];
        b.read_exact(&mut pre).await?;
        relay_accept_host(b, &relay).await.map(|_| ())
    };
    let probe = Keypair::generate();
    let (host, relay) = tokio::join!(host_connect(a, &probe, &key.public), relay_side);
    host.is_ok() && relay.is_ok()
}

#[cfg(unix)]
pub fn check_private(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(format!("{}: readable by others (mode {:o}); chmod 600 it", path.display(), mode & 0o777));
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn check_private(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Creates a file only its owner may read, failing if it exists.
pub fn create_private(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Writes a fresh key pair to `path`, which must not exist yet.
pub fn write_new_key(path: &Path) -> io::Result<Keypair> {
    let key = Keypair::generate();
    let text = serde_json::to_string_pretty(&KeyFile { private: encode_key(&key.private), public: encode_key(&key.public) }).map_err(io::Error::other)?;
    let mut file = create_private(path)?;
    file.write_all(text.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal() -> String {
        r#"{ "listen": "127.0.0.1:0", "name": "Relay.Example.net", "suffix": "Deck.Example.com.", "key_file": "k", "state_file": "s" }"#.into()
    }

    #[test]
    fn a_minimal_config_takes_the_defaults() {
        let checked = Config::parse(&minimal()).unwrap().check().unwrap();
        assert_eq!(checked.suffix, "deck.example.com");
        assert_eq!(checked.name, "relay.example.net");
        assert!(checked.reserved.is_empty());
        assert!(matches!(&checked.config.certificate, Certificate::Acme { directory, contact: None, .. } if directory == LETS_ENCRYPT));
        assert_eq!(checked.config.limits.pending_per_ip, 16);
        assert_eq!(checked.config.limits.idle_ms, 600_000);
    }

    #[test]
    fn trusting_every_host_is_off_and_refused_for_real_names() {
        assert!(!Config::parse(&minimal()).unwrap().check().unwrap().config.dev_trust_every_host);
        let every = |text: String| Config::parse(&text.replace("}", r#", "dev_trust_every_host": true }"#)).unwrap().check();
        assert!(every(minimal()).is_err(), "relay.example.net under deck.example.com");
        let local = minimal().replace("Relay.Example.net", "relay.localhost").replace("Deck.Example.com.", "deck.localhost");
        assert!(every(local.clone()).unwrap().config.dev_trust_every_host);
        assert!(every(local.replace("relay.localhost", "relay.example.net")).is_err(), "the name too must be local");
    }

    #[test]
    fn unknown_fields_and_bad_values_are_refused() {
        assert!(Config::parse(&minimal().replace("\"key_file\"", "\"keyfile\"")).is_err());
        assert!(Config::parse(&minimal().replace("}", r#", "limits": { "idle": 1 } }"#)).is_err());
        let with = |extra: &str| Config::parse(&minimal().replace("}", &format!(", {extra} }}"))).unwrap().check();
        assert!(with(r#""grants": [{ "label": "Crm", "code_sha256": "00" }]"#).is_err());
        assert!(with(r#""grants": [{ "label": "crm", "code_sha256": "00" }]"#).is_err());
        assert!(with(&format!(r#""grants": [{{ "label": "crm", "code_sha256": "{}" }}]"#, "ab".repeat(32))).is_ok());
        assert!(with(r#""trusted_hosts": ["short"]"#).is_err());
        assert!(with(&format!(r#""trusted_hosts": ["{}"]"#, encode_key(&[7; 32]))).is_ok());
        assert!(with(r#""limits": { "labels_per_tunnel": 33 }"#).is_err());
        assert!(with(r#""limits": { "pending_per_ip": 0 }"#).is_err());
        assert!(with(r#""limits": { "ping_ms": 5000, "dead_ms": 5000 }"#).is_err());
        assert!(Config::parse(&minimal().replace("Deck.Example.com.", "a..b")).unwrap().check().is_err());
    }

    #[test]
    fn the_own_name_is_a_domain_and_its_label_is_nobodys() {
        let named = |name: &str| Config::parse(&minimal().replace("Relay.Example.net", name)).unwrap().check();
        assert!(named("relay").is_err(), "one label is no domain");
        assert!(named("relay..example.net").is_err());
        assert!(named("deck.example.com").is_err(), "the suffix itself");
        assert!(Config::parse(&minimal().replace(r#""name": "Relay.Example.net", "#, "")).is_err(), "a name is needed");
        let under = named("relay.deck.example.com").unwrap();
        assert_eq!(under.reserved, vec!["relay".to_string()]);
        let granted = minimal().replace("Relay.Example.net", "relay.deck.example.com").replace("}", &format!(r#", "grants": [{{ "label": "relay", "code_sha256": "{}" }}] }}"#, "ab".repeat(32)));
        assert!(Config::parse(&granted).unwrap().check().is_err(), "a grant for the own label");
    }

    #[test]
    fn reserved_labels_join_the_own_label_and_take_no_grant() {
        let with = |extra: &str| Config::parse(&minimal().replace("Relay.Example.net", "relay.deck.example.com").replace("}", &format!(r#", {extra} }}"#))).unwrap().check();
        let checked = with(r#""reserved_labels": ["WWW", "store", "relay"]"#).unwrap();
        assert_eq!(checked.reserved, vec!["relay".to_string(), "www".to_string(), "store".to_string()]);
        assert!(with(r#""reserved_labels": ["no.dots"]"#).is_err());
        assert!(with(r#""reserved_labels": ["-x"]"#).is_err());
        let granted = format!(r#""reserved_labels": ["www"], "grants": [{{ "label": "www", "code_sha256": "{}" }}]"#, "ab".repeat(32));
        assert!(with(&granted).is_err(), "a grant for a reserved label");
    }

    #[test]
    fn the_certificate_is_by_acme_or_from_files() {
        let with = |cert: &str| Config::parse(&minimal().replace("}", &format!(r#", "certificate": {cert} }}"#)));
        let acme = with(r#"{ "acme": { "directory": "https://ca.example/dir", "contact": "mailto:ops@example.com" } }"#).unwrap().check().unwrap();
        assert!(matches!(acme.config.certificate, Certificate::Acme { ref dir, .. } if dir == Path::new("acme")));
        assert!(with(r#"{ "acme": { "directory": "ca.example" } }"#).unwrap().check().is_err());
        assert!(matches!(with(r#"{ "files": { "chain": "c.pem", "key": "k.pem" } }"#).unwrap().certificate, Certificate::Files { .. }));
        assert!(with(r#"{ "files": { "chain": "c.pem" } }"#).is_err());
        assert!(with(r#"{ "self": {} }"#).is_err());
    }

    #[test]
    fn hex_round_trips() {
        let bytes: [u8; 32] = std::array::from_fn(|i| (i * 7) as u8);
        assert_eq!(decode_hex32(&hex(&bytes)), Some(bytes));
        assert_eq!(decode_hex32(&hex(&bytes).to_uppercase()), Some(bytes));
        assert_eq!(decode_hex32(&"g".repeat(64)), None);
    }

    #[tokio::test]
    async fn a_key_file_must_be_private_and_whole() {
        let dir = std::env::temp_dir().join(format!("ari-relay-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key.json");
        let key = write_new_key(&path).unwrap();
        assert!(write_new_key(&path).is_err(), "never overwrites");
        assert_eq!(load_key(&path).await.unwrap().public, key.public);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
            assert!(load_key(&path).await.unwrap_err().contains("readable by others"));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let other = Keypair::generate();
        let text = serde_json::to_string(&KeyFile { private: encode_key(&key.private), public: encode_key(&other.public) }).unwrap();
        fs::write(&path, text).unwrap();
        assert!(load_key(&path).await.unwrap_err().contains("not the private key's"));
        let _ = fs::remove_dir_all(&dir);
    }
}

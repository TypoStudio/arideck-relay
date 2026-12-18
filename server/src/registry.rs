//! Who may hold which label.
//!
//! A label is bound to the first host key that registers it with the operator's leave: a grant (the
//! label and the SHA-256 of a one-time code, in the config) whose code the host brings, or the host's
//! key among the config's trusted hosts. Once bound, the label is that key's: the same key registers
//! it again without a code, and every other key is refused (`Taken`), code or not. Only the operator
//! undoes a binding (`ari-relay release`).
//!
//! A grant's code binds once. Its hash is kept as spent in the state file, so releasing the label
//! does not make the old code good again: a new binding needs a new code (or trust).
//!
//! The state file is the relay's one piece of state worth keeping. It is written whole to a temporary
//! file beside it (mode 0600), synced and renamed over the old one, so a crash leaves the old file or
//! the new one, never half of either. The relay reads it again when it changed on disk (a `release`
//! while it runs), so its own next write does not bring a released binding back.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use ari_relay_proto::frame::{valid_label, Outcome};
use ari_relay_proto::noise::KEY_LEN;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{create_private, encode_key, hex};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    #[serde(default)]
    bindings: BTreeMap<String, Binding>,
    /// Hex of the SHA-256 of grant codes that have bound a label.
    #[serde(default)]
    spent: BTreeSet<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    /// The host's tunnel key, base64url without padding.
    host: String,
    /// When it was bound, in seconds since the epoch.
    bound_at: u64,
}

/// What the file looked like when last read or written, to notice a change by someone else.
type Stamp = Option<(SystemTime, u64)>;

struct Disk {
    state: State,
    stamp: Stamp,
}

pub struct Registry {
    path: PathBuf,
    grants: HashMap<String, [u8; 32]>,
    trusted: Vec<[u8; KEY_LEN]>,
    every_host: bool,
    names: crate::config::NameLimits,
    disk: Mutex<Disk>,
}

impl Registry {
    /// Reads the state file (none yet is an empty state; one that does not parse is an error — the
    /// relay never starts by forgetting who holds what).
    pub fn open(path: &Path, grants: &[(String, [u8; 32])], trusted: &[[u8; KEY_LEN]]) -> Result<Registry, String> {
        let (state, stamp) = read_state(path)?;
        Ok(Registry {
            path: path.to_path_buf(),
            grants: grants.iter().cloned().collect(),
            trusted: trusted.to_vec(),
            every_host: false,
            names: Default::default(),
            disk: Mutex::new(Disk { state, stamp }),
        })
    }

    /// Local trials only (`dev_trust_every_host`): every key is trusted.
    pub fn trusting_every_host(mut self) -> Registry {
        self.every_host = true;
        self
    }

    /// How many names one host key may hold (`ari-relay`'s `usage.names_per_host`).
    pub fn with_name_limits(mut self, names: crate::config::NameLimits) -> Registry {
        self.names = names;
        self
    }

    /// The state as it is on disk now (read again when someone else changed it).
    fn fresh(&self) -> std::sync::MutexGuard<'_, Disk> {
        let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
        if stamp(&self.path) != disk.stamp {
            if let Ok((state, stamp)) = read_state(&self.path) {
                *disk = Disk { state, stamp };
            }
        }
        disk
    }

    /// The host key a label is bound to.
    pub fn host_of(&self, label: &str) -> Option<[u8; KEY_LEN]> {
        let disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
        disk.state.bindings.get(label).and_then(|b| crate::config::decode_key(&b.host))
    }

    /// The labels bound to `host`.
    pub fn labels_of(&self, host: &[u8; KEY_LEN]) -> Vec<String> {
        let me = encode_key(host);
        let disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
        disk.state.bindings.iter().filter(|(_, b)| b.host == me).map(|(l, _)| l.clone()).collect()
    }

    /// Whether `host` holds as many names as it may (and so may take no new one).
    fn full(&self, state: &State, host: &[u8; KEY_LEN]) -> bool {
        let me = encode_key(host);
        self.names.of(host).is_some_and(|max| state.bindings.values().filter(|b| b.host == me).count() >= max)
    }

    /// Labels bound now.
    pub fn bound(&self) -> usize {
        self.disk.lock().unwrap_or_else(|e| e.into_inner()).state.bindings.len()
    }

    /// What a `REGISTER` of `label` by `host` would come to, without binding or spending anything
    /// (a `CHECK`): `Ok` — this key's already, `Taken`, `Free` — nobody's and this key may take it,
    /// `NotAllowed` — nobody's, but this key needs the operator's code. Who holds a taken label is
    /// not said.
    pub fn peek(&self, host: &[u8; KEY_LEN], label: &str) -> Outcome {
        if !valid_label(label) {
            return Outcome::Malformed;
        }
        let disk = self.fresh();
        match disk.state.bindings.get(label) {
            Some(binding) if binding.host == encode_key(host) => Outcome::Ok,
            Some(_) => Outcome::Taken,
            None if self.full(&disk.state, host) => Outcome::TooMany,
            None if self.every_host || self.trusted.contains(host) => Outcome::Free,
            None => Outcome::NotAllowed,
        }
    }

    /// One label of a `REGISTER` from `host`. Blocking (it may write the state file).
    ///
    /// No code for a label with a grant is `NotAllowed`, as with no grant at all; `BadCode` is for a
    /// code that was given and does not match (or a grant whose code was already spent).
    pub fn register(&self, host: &[u8; KEY_LEN], label: &str, code: &[u8]) -> Outcome {
        if !valid_label(label) {
            return Outcome::Malformed;
        }
        let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
        if stamp(&self.path) != disk.stamp {
            match read_state(&self.path) {
                Ok((state, stamp)) => *disk = Disk { state, stamp },
                Err(why) => {
                    crate::log!("state: {why}; keeping the bindings in memory");
                }
            }
        }
        let me = encode_key(host);
        if let Some(binding) = disk.state.bindings.get(label) {
            return if binding.host == me { Outcome::Ok } else { Outcome::Taken };
        }
        if self.full(&disk.state, host) {
            return Outcome::TooMany;
        }
        let mut spend = None;
        if !self.every_host && !self.trusted.contains(host) {
            let Some(grant) = self.grants.get(label) else { return Outcome::NotAllowed };
            if code.is_empty() {
                return Outcome::NotAllowed;
            }
            let given: [u8; 32] = Sha256::digest(code).into();
            if !same(&given, grant) {
                return Outcome::BadCode;
            }
            let spent = hex(grant);
            if disk.state.spent.contains(&spent) {
                return Outcome::BadCode;
            }
            spend = Some(spent);
        }
        let mut next = disk.state.clone();
        next.bindings.insert(label.to_string(), Binding { host: me, bound_at: crate::log::unix_now() });
        if let Some(spent) = spend {
            next.spent.insert(spent);
        }
        match write_state(&self.path, &next) {
            Ok(stamp) => {
                *disk = Disk { state: next, stamp };
                Outcome::Ok
            }
            Err(e) => {
                crate::log!("state: could not write {}: {e}; label {label} not bound", self.path.display());
                Outcome::Limit
            }
        }
    }
}

/// Compares two hashes in time that does not depend on where they differ.
fn same(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn stamp(path: &Path) -> Stamp {
    let meta = fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

fn read_state(path: &Path) -> Result<(State, Stamp), String> {
    let before = stamp(path);
    match fs::read_to_string(path) {
        Ok(text) => {
            let state = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            Ok((state, before))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((State::default(), None)),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Replaces the state file atomically: a temporary file beside it, synced, renamed over it.
fn write_state(path: &Path, state: &State) -> io::Result<Stamp> {
    let text = serde_json::to_string_pretty(state).map_err(io::Error::other)?;
    write_private(path, &text)?;
    Ok(stamp(path))
}

/// `text` (and a newline) as the whole of `path`, owner-only: through a temporary file beside it,
/// synced and renamed over the old one, so a crash leaves the old file or the new one.
pub(crate) fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| io::Error::other("the file has no name"))?;
    let temp = dir.join(format!(".{}.{}.tmp", name.to_string_lossy(), std::process::id()));
    let _ = fs::remove_file(&temp);
    let written = (|| {
        let mut file = create_private(&temp)?;
        file.write_all(text.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(e);
    }
    // The rename itself is durable once the directory is synced; not every system lets a directory
    // be opened for that, and the data is already safe in the file, so a failure here is not one.
    if let Ok(d) = fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Removes `label`'s binding from the state file (the operator's `release`). Whether it was there.
pub fn release(path: &Path, label: &str) -> Result<bool, String> {
    let (mut state, _) = read_state(path)?;
    if state.bindings.remove(label).is_none() {
        return Ok(false);
    }
    write_state(path, &state).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(true)
}

/// The bindings as (label, host key, bound at), for `check`.
pub fn list(path: &Path) -> Result<Vec<(String, String, u64)>, String> {
    let (state, _) = read_state(path)?;
    Ok(state.bindings.into_iter().map(|(label, b)| (label, b.host, b.bound_at)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ari-relay-registry-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn grant(label: &str, code: &[u8]) -> (String, [u8; 32]) {
        (label.to_string(), Sha256::digest(code).into())
    }

    #[test]
    fn every_host_is_trusted_only_when_asked_and_a_bound_label_stays_its_keys() {
        let dir = dir("every");
        let path = dir.join("state.json");
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let r = Registry::open(&path, &[], &[]).unwrap();
        assert_eq!(r.register(&a, "crm", b""), Outcome::NotAllowed, "by default a key must be trusted or bring a code");
        let r = Registry::open(&path, &[], &[]).unwrap().trusting_every_host();
        assert_eq!(r.register(&a, "crm", b""), Outcome::Ok);
        assert_eq!(r.register(&b, "crm", b""), Outcome::Taken);
        assert_eq!(r.register(&b, "office", b""), Outcome::Ok);
    }

    #[test]
    fn a_label_belongs_to_the_first_key_with_leave() {
        let dir = dir("first");
        let path = dir.join("state.json");
        let (a, b, t) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let r = Registry::open(&path, &[grant("crm", b"secret")], &[t]).unwrap();
        assert_eq!(r.register(&a, "crm", b""), Outcome::NotAllowed);
        assert_eq!(r.register(&a, "crm", b"wrong"), Outcome::BadCode);
        assert_eq!(r.register(&a, "other", b"secret"), Outcome::NotAllowed);
        assert_eq!(r.register(&a, "Bad", b""), Outcome::Malformed);
        assert_eq!(r.register(&a, "crm", b"secret"), Outcome::Ok);
        assert_eq!(r.register(&a, "crm", b""), Outcome::Ok, "the same key again, no code");
        assert_eq!(r.register(&b, "crm", b"secret"), Outcome::Taken);
        assert_eq!(r.register(&t, "crm", b""), Outcome::Taken, "trust does not take a bound label");
        assert_eq!(r.register(&t, "office", b""), Outcome::Ok);
        assert_eq!(r.bound(), 2);

        // Across a restart.
        let r = Registry::open(&path, &[grant("crm", b"secret")], &[t]).unwrap();
        assert_eq!(r.register(&b, "crm", b"secret"), Outcome::Taken);
        assert_eq!(r.register(&a, "crm", b""), Outcome::Ok);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_released_label_does_not_take_its_spent_code_again() {
        let dir = dir("release");
        let path = dir.join("state.json");
        let (a, b) = ([1u8; 32], [2u8; 32]);
        let r = Registry::open(&path, &[grant("crm", b"secret")], &[]).unwrap();
        assert_eq!(r.register(&a, "crm", b"secret"), Outcome::Ok);
        assert!(release(&path, "crm").unwrap());
        assert!(!release(&path, "crm").unwrap());
        // The running registry sees the release, and the code is spent.
        assert_eq!(r.register(&b, "crm", b"secret"), Outcome::BadCode);
        assert!(list(&path).unwrap().is_empty());
        // A new grant for the label binds it again.
        let r = Registry::open(&path, &[grant("crm", b"fresh")], &[]).unwrap();
        assert_eq!(r.register(&b, "crm", b"fresh"), Outcome::Ok);
        assert_eq!(list(&path).unwrap()[0].1, encode_key(&b));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_state_file_that_does_not_parse_stops_the_relay() {
        let dir = dir("broken");
        let path = dir.join("state.json");
        fs::write(&path, "{ not json").unwrap();
        assert!(Registry::open(&path, &[], &[]).is_err());
        fs::write(&path, r#"{ "bindings": {}, "extra": 1 }"#).unwrap();
        assert!(Registry::open(&path, &[], &[]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hashes_compare_whole() {
        let a = [9u8; 32];
        let mut b = a;
        assert!(same(&a, &b));
        b[31] ^= 1;
        assert!(!same(&a, &b));
    }
}

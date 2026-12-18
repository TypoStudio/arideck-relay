//! How much each host's guests moved through the relay, kept per day, and the monthly cap on it.
//!
//! What is counted is what the relay already counts for its traffic lines: the bytes a guest sent to a
//! host and the bytes it got back, for web guests and share guests alike, per label. Each label is
//! bound to one host key, so the bytes are kept by host key and label, per UTC day. Nothing else is
//! kept: no content, no guest address, no time finer than a day.
//!
//! The file (`usage.json`, beside the state file) is written whole and owner-only, the way the state
//! file is, every `limits.usage_flush_ms` and when the relay stops: a restart loses at most that much.
//! Days are kept for [`DAYS_KEPT`]; older ones are folded into their month, and months older than
//! [`MONTHS_KEPT`] are dropped, so the file stays small.
//!
//! The cap is per host key per UTC calendar month, over all its labels (more names do not get more):
//! over it, the relay takes no new guest for that host's labels — guests already in stay, and the
//! host's tunnel stays up so it can be told (`USAGE`). It opens again at the start of the next month,
//! or when the operator raises the cap.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ari_relay_proto::noise::KEY_LEN;
use serde::{Deserialize, Serialize};

use crate::config::encode_key;
use crate::log::{civil_from_days, days_from_civil};

/// Days kept one by one; older ones are folded into their month.
pub const DAYS_KEPT: i64 = 62;
/// Months kept (whole ones, folded).
pub const MONTHS_KEPT: usize = 24;
const VERSION: u32 = 1;

/// Bytes from guests and to guests.
pub type Bytes = [u64; 2];
/// Host key → label → bytes.
type ByHost = BTreeMap<String, BTreeMap<String, Bytes>>;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub version: u32,
    /// `YYYY-MM-DD` (UTC) → host → label → bytes.
    #[serde(default)]
    pub days: BTreeMap<String, ByHost>,
    /// `YYYY-MM` → host → label → bytes, of the days folded.
    #[serde(default)]
    pub months: BTreeMap<String, ByHost>,
}

/// A day's and its month's keys, of seconds since the epoch.
pub fn day_of(unix: u64) -> (String, String) {
    let (y, m, d) = civil_from_days((unix / 86_400) as i64);
    (format!("{y:04}-{m:02}-{d:02}"), format!("{y:04}-{m:02}"))
}

/// When the month of `unix` ends (UTC): the next month's first second.
pub fn month_end(unix: u64) -> u64 {
    let (y, m, _) = civil_from_days((unix / 86_400) as i64);
    (days_from_civil(y, m + 1, 1) * 86_400) as u64
}

fn add(to: &mut Bytes, more: Bytes) {
    to[0] = to[0].saturating_add(more[0]);
    to[1] = to[1].saturating_add(more[1]);
}

impl File {
    /// Adds `bytes` for `host`'s `label` on the day of `unix`, and folds what is past keeping.
    pub fn add(&mut self, host: &str, label: &str, bytes: Bytes, unix: u64) {
        if bytes == [0, 0] {
            return;
        }
        let (day, _) = day_of(unix);
        add(self.days.entry(day).or_default().entry(host.to_string()).or_default().entry(label.to_string()).or_default(), bytes);
        self.fold(unix);
    }

    /// Folds days older than [`DAYS_KEPT`] into their month; drops months past [`MONTHS_KEPT`].
    pub fn fold(&mut self, unix: u64) {
        let (oldest, _) = day_of(unix.saturating_sub(DAYS_KEPT as u64 * 86_400));
        let old: Vec<String> = self.days.range(..oldest).map(|(d, _)| d.clone()).collect();
        for day in old {
            let Some(hosts) = self.days.remove(&day) else { continue };
            let month = self.months.entry(day[..7].to_string()).or_default();
            for (host, labels) in hosts {
                let into = month.entry(host).or_default();
                for (label, bytes) in labels {
                    add(into.entry(label).or_default(), bytes);
                }
            }
        }
        while self.months.len() > MONTHS_KEPT {
            let first = self.months.keys().next().cloned();
            if let Some(first) = first {
                self.months.remove(&first);
            }
        }
    }

    /// `host`'s bytes by label in the month `month` (`YYYY-MM`): its days, and what was folded.
    pub fn month(&self, host: &str, month: &str) -> BTreeMap<String, Bytes> {
        let mut out: BTreeMap<String, Bytes> = BTreeMap::new();
        let days = self.days.iter().filter(|(d, _)| d.starts_with(month)).map(|(_, h)| h);
        for hosts in days.chain(self.months.get(month)) {
            for (label, bytes) in hosts.get(host).into_iter().flatten() {
                add(out.entry(label.clone()).or_default(), *bytes);
            }
        }
        out
    }

    /// `host`'s bytes by label on the day `day` (`YYYY-MM-DD`).
    pub fn day(&self, host: &str, day: &str) -> BTreeMap<String, Bytes> {
        self.days.get(day).and_then(|h| h.get(host)).cloned().unwrap_or_default()
    }

    /// Every host with bytes in `month`.
    pub fn hosts(&self, month: &str) -> Vec<String> {
        let mut hosts: Vec<String> = self.days.iter().filter(|(d, _)| d.starts_with(month)).chain(self.months.get_key_value(month)).flat_map(|(_, h)| h.keys().cloned()).collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }
}

/// Reads a usage file; none yet is an empty one. One that does not parse is an error: the relay does
/// not start by forgetting what was used.
pub fn read(path: &Path) -> Result<File, String> {
    match fs::read(path) {
        Ok(bytes) => {
            let file: File = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            if file.version != VERSION {
                return Err(format!("{}: version {} is not {VERSION}", path.display(), file.version));
            }
            Ok(file)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(File { version: VERSION, ..File::default() }),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The monthly cap, in bytes both ways together; `None` is no cap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    pub default: Option<u64>,
    /// Per host key (base64url): its own cap, or `None` for none.
    pub hosts: HashMap<String, Option<u64>>,
}

impl Caps {
    pub fn of(&self, host: &str) -> Option<u64> {
        self.hosts.get(host).copied().unwrap_or(self.default)
    }
}

/// Where a host is against its cap this month.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Standing {
    /// Bytes both ways, this month.
    pub used: u64,
    /// The cap (`None`: no cap).
    pub cap: Option<u64>,
    /// When the month ends (UTC), and with it the count.
    pub resets_at: u64,
}

impl Standing {
    pub fn over(&self) -> bool {
        self.cap.is_some_and(|cap| self.used >= cap)
    }
}

/// The running relay's usage: what was flushed into the file's days, and this month's totals per host.
pub struct Usage {
    path: PathBuf,
    caps: Caps,
    file: Mutex<File>,
}

impl Usage {
    pub fn open(path: &Path, caps: Caps) -> Result<Usage, String> {
        Ok(Usage { path: path.to_path_buf(), caps, file: Mutex::new(read(path)?) })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Adds counted bytes (host, label, bytes) at `unix`, and writes the file when something was added.
    pub fn record(&self, counted: &[(String, String, Bytes)], unix: u64) -> io::Result<()> {
        let mut file = self.file.lock().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        for (host, label, bytes) in counted {
            if *bytes != [0, 0] {
                file.add(host, label, *bytes, unix);
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        let text = serde_json::to_string_pretty(&*file).map_err(io::Error::other)?;
        crate::registry::write_private(&self.path, &text)
    }

    /// `host`'s standing at `unix`, with `unflushed` bytes counted but not recorded yet.
    pub fn standing(&self, host: &[u8; KEY_LEN], unflushed: u64, unix: u64) -> Standing {
        let host = encode_key(host);
        let (_, month) = day_of(unix);
        let flushed: u64 = self.file.lock().unwrap_or_else(|e| e.into_inner()).month(&host, &month).values().map(|b| b[0].saturating_add(b[1])).sum();
        Standing { used: flushed.saturating_add(unflushed), cap: self.caps.of(&host), resets_at: month_end(unix) }
    }
}

/// `usage` for the operator: per host key and label, today and this month, from the file at `unix`.
pub fn report(file: &File, caps: &Caps, unix: u64) -> String {
    let (today, month) = day_of(unix);
    let mut out = String::new();
    let hosts = file.hosts(&month);
    out.push_str(&format!("month {month} (UTC; resets {}), today {today}\n", crate::log::timestamp(std::time::UNIX_EPOCH + std::time::Duration::from_secs(month_end(unix)))));
    if hosts.is_empty() {
        out.push_str("no traffic this month\n");
    }
    for host in hosts {
        let by_label = file.month(&host, &month);
        let total: u64 = by_label.values().map(|b| b[0] + b[1]).sum();
        let cap = match caps.of(&host) {
            Some(cap) => format!("{} of {} ({}%)", size(total), size(cap), total.saturating_mul(100) / cap.max(1)),
            None => format!("{} (no cap)", size(total)),
        };
        out.push_str(&format!("host {host}: this month {cap}\n"));
        let today_of = file.day(&host, &today);
        for (label, bytes) in by_label {
            let t = today_of.get(&label).copied().unwrap_or_default();
            out.push_str(&format!("  {label}: month {} in, {} out; today {} in, {} out\n", size(bytes[0]), size(bytes[1]), size(t[0]), size(t[1])));
        }
    }
    out
}

/// Bytes as a person reads them (decimal units, as transfer allowances are written).
pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEC_31: u64 = 1_798_675_200; // 2026-12-31T00:00:00Z
    const JAN_1: u64 = DEC_31 + 86_400; // 2027-01-01

    #[test]
    fn days_and_months_are_utc() {
        assert_eq!(day_of(DEC_31), ("2026-12-31".into(), "2026-12".into()));
        assert_eq!(day_of(JAN_1 - 1).0, "2026-12-31");
        assert_eq!(day_of(JAN_1), ("2027-01-01".into(), "2027-01".into()));
        assert_eq!(month_end(DEC_31), JAN_1);
        assert_eq!(month_end(JAN_1), JAN_1 + 31 * 86_400);
        // February of a leap year.
        assert_eq!(day_of(month_end(1_833_062_400)), ("2028-03-01".into(), "2028-03".into()));
    }

    #[test]
    fn bytes_add_up_by_host_and_label_and_a_new_month_starts_at_nothing() {
        let mut file = File { version: VERSION, ..File::default() };
        file.add("h1", "crm", [10, 90], DEC_31);
        file.add("h1", "crm", [5, 5], DEC_31 + 60);
        file.add("h1", "share-a", [1, 1], DEC_31);
        file.add("h2", "crm2", [7, 7], DEC_31);
        file.add("h1", "crm", [0, 0], DEC_31);
        assert_eq!(file.month("h1", "2026-12").get("crm"), Some(&[15, 95]));
        assert_eq!(file.month("h1", "2026-12").values().map(|b| b[0] + b[1]).sum::<u64>(), 112);
        assert_eq!(file.hosts("2026-12"), vec!["h1".to_string(), "h2".to_string()]);
        // The month rolls over: nothing yet in January, December kept.
        file.add("h1", "crm", [1, 0], JAN_1);
        assert_eq!(file.month("h1", "2027-01").values().map(|b| b[0] + b[1]).sum::<u64>(), 1);
        assert_eq!(file.month("h1", "2026-12").get("crm"), Some(&[15, 95]));
    }

    #[test]
    fn old_days_fold_into_their_month_and_old_months_go() {
        let mut file = File { version: VERSION, ..File::default() };
        file.add("h", "a", [1, 2], DEC_31);
        let later = DEC_31 + (DAYS_KEPT as u64 + 1) * 86_400;
        file.add("h", "a", [3, 4], later);
        assert!(!file.days.contains_key("2026-12-31"), "folded");
        assert_eq!(file.month("h", "2026-12").get("a"), Some(&[1, 2]), "still counted in its month");
        for n in 0..(MONTHS_KEPT as u64 + 5) {
            file.add("h", "a", [1, 1], later + n * 31 * 86_400);
        }
        file.fold(later + (MONTHS_KEPT as u64 + 8) * 31 * 86_400);
        assert!(file.months.len() <= MONTHS_KEPT);
        assert!(!file.months.contains_key("2026-12"));
    }

    #[test]
    fn the_file_is_written_owner_only_and_read_back_and_a_bad_one_is_an_error() {
        let dir = std::env::temp_dir().join(format!("ari-relay-usage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("usage.json");
        let usage = Usage::open(&path, Caps { default: Some(100), hosts: HashMap::new() }).unwrap();
        let host = [7u8; KEY_LEN];
        usage.record(&[(encode_key(&host), "crm".into(), [30, 40])], DEC_31).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let again = Usage::open(&path, Caps { default: Some(100), hosts: HashMap::new() }).unwrap();
        let s = again.standing(&host, 0, DEC_31 + 10);
        assert_eq!((s.used, s.cap, s.resets_at, s.over()), (70, Some(100), JAN_1, false));
        assert!(again.standing(&host, 30, DEC_31).over(), "unflushed bytes count");
        assert!(!again.standing(&host, 30, JAN_1).over(), "a new month starts at nothing");
        let unlimited = Usage::open(&path, Caps { default: Some(1), hosts: HashMap::from([(encode_key(&host), None)]) }).unwrap();
        assert!(!unlimited.standing(&host, 0, DEC_31).over());
        fs::write(&path, "not json").unwrap();
        assert!(Usage::open(&path, Caps::default()).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_report_says_each_host_and_label_against_its_cap() {
        let mut file = File { version: VERSION, ..File::default() };
        file.add("hostkey1", "crm", [1_500_000, 500_000], DEC_31);
        file.add("hostkey2", "memo", [10, 20], DEC_31 - 86_400);
        let caps = Caps { default: Some(10_000_000), hosts: HashMap::from([("hostkey2".to_string(), None)]) };
        let text = report(&file, &caps, DEC_31 + 100);
        assert!(text.contains("month 2026-12 (UTC; resets 2027-01-01T00:00:00Z), today 2026-12-31"), "{text}");
        assert!(text.contains("host hostkey1: this month 2.00 MB of 10.00 MB (20%)"), "{text}");
        assert!(text.contains("  crm: month 1.50 MB in, 500.00 KB out; today 1.50 MB in, 500.00 KB out"), "{text}");
        assert!(text.contains("host hostkey2: this month 30 B (no cap)"), "{text}");
        assert!(text.contains("  memo: month 10 B in, 20 B out; today 0 B in, 0 B out"), "{text}");
    }
}

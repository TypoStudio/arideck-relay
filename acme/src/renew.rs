//! Keeping a certificate renewed by itself, in a long-running process.
//!
//! When: the CA's ACME Renewal Information (ARI, RFC 9773) when the directory offers it — a window
//! the CA suggests, a time picked inside it, asked again when its `Retry-After` says — and
//! otherwise at about two-thirds of the certificate's actual lifetime, read from the certificate.
//! No fixed "N days before expiry": certificates get shorter (Let's Encrypt: 90 days, then 64 from
//! 2027-02, 45 from 2028-02; 6-day ones exist), and this fits each.
//!
//! Waiting is in short slices against the wall clock, so a laptop that slept or a clock that
//! changed is noticed within one slice instead of after the whole wait (a monotonic timer does
//! not count the time asleep). A failure is retried with a growing pause; the current
//! certificate stays in use meanwhile. A certificate that is missing or already expired is asked
//! for at once.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::SigningKey;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{der, obtain_replacing, AcmeError, Challenges, Directory, Issued};

/// The pauses and limits of [`keep_renewed`]. [`Timing::default`] is what a real CA wants; tests
/// shorten it.
#[derive(Clone, Debug)]
pub struct Timing {
    /// The longest single sleep: the wall clock is looked at again after at most this long.
    pub slice: Duration,
    /// The pause after the first failure; it doubles after each further one, up to `retry_max`.
    pub retry_first: Duration,
    pub retry_max: Duration,
    /// After a `rateLimited` refusal, at least this long.
    pub rate_limited: Duration,
    /// How often ARI is asked again when the CA names no `Retry-After`, and the longest such wait.
    pub ari_recheck: Duration,
    /// The shortest wait a `Retry-After` is taken to mean.
    pub ari_recheck_min: Duration,
    /// How long one attempt at a certificate may take.
    pub issue_within: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            slice: Duration::from_secs(10 * 60),
            retry_first: Duration::from_secs(10 * 60),
            retry_max: Duration::from_secs(6 * 3600),
            rate_limited: Duration::from_secs(3 * 3600),
            ari_recheck: Duration::from_secs(6 * 3600),
            ari_recheck_min: Duration::from_secs(60),
            issue_within: Duration::from_secs(5 * 60),
        }
    }
}

/// Where a renewal time came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Basis {
    /// The CA's suggested window (ARI).
    Ari,
    /// About two-thirds of the certificate's lifetime.
    Lifetime,
    /// No usable certificate: now.
    Missing,
}

impl Basis {
    pub fn as_str(self) -> &'static str {
        match self {
            Basis::Ari => "ari",
            Basis::Lifetime => "lifetime",
            Basis::Missing => "missing",
        }
    }
}

/// What [`keep_renewed`] tells its caller, as it happens.
#[derive(Clone, Debug)]
pub enum Event {
    /// The next renewal is at `at` (Unix seconds); the certificate in use ends at `not_after`.
    Scheduled { at: i64, basis: Basis, not_after: Option<i64> },
    /// Asking the CA now.
    Asking,
    /// A new certificate: put it in use and keep it.
    Issued(Issued),
    /// This attempt failed; the next is at `retry_at`. `failures` counts the ones in a row.
    Failed { error: AcmeError, failures: u32, retry_at: i64, not_after: Option<i64> },
}

/// The CA's suggested renewal window for a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenewalInfo {
    pub start: i64,
    pub end: i64,
    /// When to ask again, from `Retry-After`.
    pub retry_after: Option<Duration>,
}

fn now_s() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// A number in [0, 1) that is the same for the same certificate: where in a window to renew, so a
/// restart does not move it and many hosts do not all renew at the same second.
fn spread(cert_der: &[u8]) -> f64 {
    let hash = Sha256::digest(cert_der);
    let n = u64::from_be_bytes(hash[..8].try_into().unwrap_or([0; 8]));
    (n >> 11) as f64 / (1u64 << 53) as f64
}

/// The renewal time from the lifetime alone: between 62% and 70% of the way from `notBefore` to
/// `notAfter` (`spread` picks where), so about a third of the lifetime is left for retries. A
/// 90-day certificate renews with 27–34 days left, a 6-day one with about two days left.
pub fn lifetime_point(not_before: i64, not_after: i64, spread: f64) -> i64 {
    let life = (not_after - not_before).max(0) as f64;
    not_before + (life * (0.62 + 0.08 * spread.clamp(0.0, 1.0))) as i64
}

/// The ARI identifier of a certificate (RFC 9773 §4.1): base64url of the Authority Key
/// Identifier's `keyIdentifier`, a dot, base64url of the serial number's encoded bytes.
pub fn cert_id(cert_der: &[u8]) -> Option<String> {
    let (aki, serial) = der::aki_and_serial(cert_der)?;
    Some(format!("{}.{}", URL_SAFE_NO_PAD.encode(aki), URL_SAFE_NO_PAD.encode(serial)))
}

/// RFC 3339 date-time to Unix seconds: `2026-01-02T03:04:05Z`, with optional fractions and a
/// `+hh:mm`/`-hh:mm` offset. Fractions are dropped.
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> { b[r].iter().try_fold(0i64, |n, c| c.is_ascii_digit().then(|| n * 10 + (c - b'0') as i64)) };
    let (year, month, day, hour, minute, second) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut rest = &b[19..];
    if rest.first() == Some(&b'.') {
        let digits = rest[1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        rest = &rest[1 + digits..];
    }
    let offset = match rest {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), h1, h2, b':', m1, m2] => {
            let two = |a: u8, b: u8| -> Option<i64> { (a.is_ascii_digit() && b.is_ascii_digit()).then(|| ((a - b'0') * 10 + (b - b'0')) as i64) };
            let minutes = two(*h1, *h2)? * 60 + two(*m1, *m2)?;
            if *sign == b'+' {
                minutes * 60
            } else {
                -minutes * 60
            }
        }
        _ => return None,
    };
    Some(der::days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second.min(59) - offset)
}

/// Asks the CA when to renew `cert_der` (RFC 9773 §4.2). `Ok(None)` when the directory offers no
/// renewal information; an error when it does but the answer is missing or does not read.
pub async fn renewal_info(client: &reqwest::Client, directory: &Directory, cert_der: &[u8]) -> Result<Option<RenewalInfo>, AcmeError> {
    let index: Value = get_json(client, directory.0.clone()).await?.0;
    let Some(base) = index["renewalInfo"].as_str() else { return Ok(None) };
    let id = cert_id(cert_der).ok_or_else(|| AcmeError::Protocol("the certificate has no authority key identifier".into()))?;
    let base = crate::checked_for(directory, base)?;
    let url = url::Url::parse(&format!("{}/{id}", base.as_str().trim_end_matches('/'))).map_err(|_| AcmeError::Protocol("a renewalInfo URL that does not join".into()))?;
    let (doc, retry_after) = get_json(client, url).await?;
    let window = &doc["suggestedWindow"];
    let (Some(start), Some(end)) = (window["start"].as_str().and_then(parse_rfc3339), window["end"].as_str().and_then(parse_rfc3339)) else {
        return Err(AcmeError::Protocol("renewal information with no readable window".into()));
    };
    if end < start {
        return Err(AcmeError::Protocol("a renewal window that ends before it starts".into()));
    }
    Ok(Some(RenewalInfo { start, end, retry_after }))
}

async fn get_json(client: &reqwest::Client, url: url::Url) -> Result<(Value, Option<Duration>), AcmeError> {
    let response = client.get(url).header("accept", "application/json").timeout(Duration::from_secs(30)).send().await.map_err(crate::network)?;
    let reply = crate::read(response).await?;
    if reply.status != 200 {
        return Err(AcmeError::Rejected { status: reply.status, kind: String::new(), detail: "the CA did not answer the request".into() });
    }
    let retry_after = reply.retry_after;
    Ok((reply.json()?, retry_after))
}

/// When a certificate is due for renewal: [`next_renewal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Due {
    /// Renew at this time (Unix seconds); now or earlier means at once.
    pub at: i64,
    pub basis: Basis,
    /// When the certificate in use ends, if there is one that reads.
    pub not_after: Option<i64>,
    /// Ask again by this time even if `at` is later (ARI may move the window).
    pub look_again: i64,
}

/// When to renew `leaf` (the certificate in use, DER) and why: the CA's ARI window if it offers
/// one, otherwise two-thirds of the lifetime; at once when there is none or it has expired. For a
/// caller with its own loop; [`keep_renewed`] is the whole loop.
pub async fn next_renewal(client: &reqwest::Client, directory: &Directory, leaf: Option<&[u8]>, timing: &Timing) -> Due {
    let (at, basis, not_after, look_again) = schedule(client, directory, leaf, timing, now_s()).await;
    Due { at, basis, not_after, look_again }
}

/// The pause after the `failures`-th failure in a row: `retry_first`, doubling, up to `retry_max`;
/// at least `rate_limited` after a rate-limit refusal.
pub fn retry_pause(timing: &Timing, failures: u32, error: &AcmeError) -> Duration {
    let doubled = timing.retry_first.saturating_mul(1u32 << failures.saturating_sub(1).min(16));
    let wait = doubled.min(timing.retry_max);
    if error.code() == "rate_limited" {
        wait.max(timing.rate_limited)
    } else {
        wait
    }
}

/// When to renew `leaf` and why, and when to look again (ARI's `Retry-After`) if sooner.
async fn schedule(client: &reqwest::Client, directory: &Directory, leaf: Option<&[u8]>, timing: &Timing, now: i64) -> (i64, Basis, Option<i64>, i64) {
    let Some(leaf) = leaf else { return (now, Basis::Missing, None, now) };
    let Some((not_before, not_after)) = der::validity(leaf) else { return (now, Basis::Missing, None, now) };
    if not_after <= now {
        return (now, Basis::Missing, Some(not_after), now);
    }
    let by_life = lifetime_point(not_before, not_after, spread(leaf));
    let recheck = now + timing.ari_recheck.as_secs() as i64;
    match renewal_info(client, directory, leaf).await {
        Ok(Some(info)) => {
            let at = if info.end <= now { now } else { (info.start + ((info.end - info.start) as f64 * spread(leaf)) as i64).max(now) };
            let again = info.retry_after.map_or(timing.ari_recheck, |r| r.clamp(timing.ari_recheck_min, timing.ari_recheck));
            // Never later than the certificate itself allows.
            (at.min(not_after), Basis::Ari, Some(not_after), now + again.as_secs() as i64)
        }
        // No ARI, or it failed: the lifetime decides, and ARI is asked again later.
        Ok(None) | Err(_) => (by_life, Basis::Lifetime, Some(not_after), recheck),
    }
}

/// Sleeps until the wall clock reads `unix`, in slices of at most `slice` so that time asleep and
/// clock changes are noticed. Returns at once if that time is past.
pub async fn sleep_until(unix: i64, slice: Duration) {
    loop {
        let left = unix - now_s();
        if left <= 0 {
            return;
        }
        tokio::time::sleep(Duration::from_secs(left as u64).min(slice)).await;
    }
}

/// Keeps `name`'s certificate renewed, forever: run it as its own task. `leaf` is the certificate
/// in use now (its DER), if any. Each step is told to `on`: [`Event::Issued`] is the new
/// certificate to put in use and keep. The account's terms are agreed to as in [`crate::obtain`].
#[allow(clippy::too_many_arguments)]
pub async fn keep_renewed(
    client: reqwest::Client,
    directory: Directory,
    account_key: SigningKey,
    contact: Option<String>,
    name: String,
    cert_key: SigningKey,
    challenges: std::sync::Arc<Challenges>,
    mut leaf: Option<Vec<u8>>,
    timing: Timing,
    mut on: impl FnMut(Event) + Send,
) {
    let mut failures: u32 = 0;
    loop {
        let now = now_s();
        let (at, basis, not_after, look_again) = schedule(&client, &directory, leaf.as_deref(), &timing, now).await;
        if at > now {
            on(Event::Scheduled { at, basis, not_after });
            sleep_until(at.min(look_again), timing.slice).await;
            continue;
        }
        on(Event::Asking);
        let replaces = leaf.as_deref().and_then(cert_id);
        match obtain_replacing(&client, &directory, &account_key, contact.as_deref(), &name, &cert_key, &challenges, timing.issue_within, replaces.as_deref()).await {
            Ok(issued) => {
                failures = 0;
                leaf = issued.chain_der.first().cloned();
                on(Event::Issued(issued));
            }
            Err(error) => {
                failures = failures.saturating_add(1);
                let wait = retry_pause(&timing, failures, &error);
                let retry_at = now_s() + wait.as_secs() as i64;
                on(Event::Failed { error, failures, retry_at, not_after });
                sleep_until(retry_at, timing.slice).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_reads() {
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_rfc3339("2026-12-13T08:30:00Z"), Some(1_797_150_600));
        assert_eq!(parse_rfc3339("2026-12-13T08:30:00.123456Z"), Some(1_797_150_600));
        assert_eq!(parse_rfc3339("2026-12-13T17:30:00+09:00"), Some(1_797_150_600));
        assert_eq!(parse_rfc3339("2026-12-13T07:30:00-01:00"), Some(1_797_150_600));
        for bad in ["", "2026-12-13", "2026-13-13T08:30:00Z", "2026-12-13T08:30:00", "2026-12-13T08:30:00.Z", "2026-12-13T08:30:00+0900", "x026-12-13T08:30:00Z"] {
            assert_eq!(parse_rfc3339(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_lifetime_point_is_about_two_thirds_for_every_length() {
        let day = 86_400;
        for days in [90, 64, 45, 6] {
            let life = days * day;
            for spread in [0.0, 0.5, 0.999] {
                let at = lifetime_point(0, life, spread);
                assert!(at >= life * 62 / 100 && at <= life * 70 / 100, "{days} days, spread {spread}: {at}");
                // At least a quarter of the lifetime is left for retries.
                assert!(life - at >= life / 4);
            }
        }
        assert_eq!(lifetime_point(100, 50, 0.5), 100, "a certificate that ends before it starts renews now");
    }

    #[test]
    fn the_spread_is_stable_and_in_range() {
        let a = spread(b"one certificate");
        assert_eq!(a, spread(b"one certificate"));
        assert!((0.0..1.0).contains(&a));
        assert_ne!(a, spread(b"another certificate"));
    }
}

//! The few pieces of DER this crate makes and reads, by hand, in the style of the Ari Deck app's
//! gate certificate: a CSR, the TLS-ALPN-01 challenge
//! certificate, and the `notAfter` of an issued certificate. Three fixed shapes do not need an X.509
//! library, and a reader that only walks the outer layers has little room to go wrong.

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest, Sha256};

fn len(n: usize) -> Vec<u8> {
    match n {
        0..=0x7f => vec![n as u8],
        0x80..=0xff => vec![0x81, n as u8],
        0x100..=0xffff => vec![0x82, (n >> 8) as u8, n as u8],
        _ => vec![0x83, (n >> 16) as u8, (n >> 8) as u8, n as u8],
    }
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(len(body.len()));
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}

fn uint(bytes: &[u8]) -> Vec<u8> {
    let mut b: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
    if b.is_empty() || b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    tlv(0x02, &b)
}

fn bits(bytes: &[u8]) -> Vec<u8> {
    tlv(0x03, &[&[0u8][..], bytes].concat())
}

const OID_EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_ECDSA_SHA256: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const OID_COMMON_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x04, 0x03];
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x11];
/// PKCS #9 `extensionRequest`: how a CSR asks for extensions (here, the SAN).
const OID_EXTENSION_REQUEST: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
/// `id-pe-acmeIdentifier` (RFC 8737 §6.1), 1.3.6.1.5.5.7.1.31.
const OID_ACME_IDENTIFIER: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];

/// A Common Name may be at most 64 characters (RFC 5280's `ub-common-name`). A longer name goes in
/// the SAN only, which is where a CA reads it anyway.
const MAX_COMMON_NAME: usize = 64;

fn extension(oid: &[u8], critical: bool, value: Vec<u8>) -> Vec<u8> {
    let mut parts = vec![oid.to_vec()];
    if critical {
        parts.push(vec![0x01, 0x01, 0xff]);
    }
    parts.push(tlv(0x04, &value));
    seq(&parts)
}

/// The key's `SubjectPublicKeyInfo`.
pub(crate) fn spki(key: &SigningKey) -> Vec<u8> {
    let public = key.verifying_key().to_encoded_point(false);
    seq(&[seq(&[OID_EC_PUBLIC_KEY.to_vec(), OID_P256.to_vec()]), bits(public.as_bytes())])
}

/// A SAN holding the one DNS name.
fn san(name: &str) -> Vec<u8> {
    seq(&[tlv(0x82, name.as_bytes())])
}

fn sign(key: &SigningKey, tbs: &[u8]) -> Vec<u8> {
    let signature: Signature = key.sign(tbs);
    signature.to_der().as_bytes().to_vec()
}

/// The key in the form TLS takes it: SEC1 `ECPrivateKey` DER. For the acceptor that serves the
/// challenge certificate (`rustls::pki_types::PrivateSec1KeyDer`).
pub fn key_der(key: &SigningKey) -> Vec<u8> {
    let public = key.verifying_key().to_encoded_point(false);
    // ECPrivateKey ::= SEQUENCE { version 1, privateKey OCTET STRING, [0] parameters, [1] publicKey }
    seq(&[vec![0x02, 0x01, 0x01], tlv(0x04, &key.to_bytes()), tlv(0xa0, OID_P256), tlv(0xa1, &bits(public.as_bytes()))])
}

/// A PKCS #10 certificate request for `name`, signed by the certificate's own key (ECDSA P-256,
/// SHA-256): the Common Name (when it fits) and the SAN are both `name`. ACME's `finalize` takes it.
pub fn csr_der(name: &str, key: &SigningKey) -> Vec<u8> {
    let subject = if name.len() <= MAX_COMMON_NAME {
        seq(&[set(&[seq(&[OID_COMMON_NAME.to_vec(), tlv(0x0c, name.as_bytes())])])])
    } else {
        seq(&[])
    };
    let request = seq(&[OID_EXTENSION_REQUEST.to_vec(), set(&[seq(&[extension(OID_SUBJECT_ALT_NAME, false, san(name))])])]);
    // CertificationRequestInfo ::= SEQUENCE { version 0, subject, subjectPKInfo, [0] attributes }
    let info = seq(&[vec![0x02, 0x01, 0x00], subject, spki(key), tlv(0xa0, &request)]);
    let signature = sign(key, &info);
    seq(&[info, seq(&[OID_ECDSA_SHA256.to_vec()]), bits(&signature)])
}

/// The self-signed certificate RFC 8737 §3 asks for: its SAN is exactly `name`, and it carries the
/// critical `acmeIdentifier` extension whose value is the SHA-256 of the key authorization. Good for a
/// week from a day ago — the CA looks at it once, within minutes, and a skewed clock should not fail it.
pub fn challenge_cert_der(name: &str, key_authorization_sha256: &[u8; 32], key: &SigningKey) -> Vec<u8> {
    let now = unix_now();
    // No RNG: the serial only has to differ between challenges, and the hash already does.
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hasher.update(key_authorization_sha256);
    hasher.update(now.to_be_bytes());
    let digest = hasher.finalize();
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&digest[..16]);
    serial[0] &= 0x7f;
    let algorithm = seq(&[OID_ECDSA_SHA256.to_vec()]);
    let subject = seq(&[set(&[seq(&[OID_COMMON_NAME.to_vec(), tlv(0x0c, b"ACME TLS-ALPN-01 challenge")])])]);
    let day = 24 * 3600;
    let validity = seq(&[time(now - day), time(now + 7 * day)]);
    let extensions = seq(&[
        extension(OID_SUBJECT_ALT_NAME, false, san(name)),
        // The value is the DER of `Authorization ::= OCTET STRING (SIZE (32))`, inside the
        // extension's own OCTET STRING.
        extension(OID_ACME_IDENTIFIER, true, tlv(0x04, key_authorization_sha256)),
    ]);
    let tbs = seq(&[
        vec![0xa0, 0x03, 0x02, 0x01, 0x02],
        uint(&serial),
        algorithm.clone(),
        subject.clone(),
        validity,
        subject,
        spki(key),
        tlv(0xa3, &extensions),
    ]);
    let signature = sign(key, &tbs);
    seq(&[tbs, algorithm, bits(&signature)])
}

/// `extKeyUsage` (2.5.29.37) with `id-kp-serverAuth` (1.3.6.1.5.5.7.3.1).
const OID_EXT_KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x25];
const OID_SERVER_AUTH: &[u8] = &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

/// A certificate for `name` signed by its own `key`, good for `days` from a day ago: a server
/// certificate (SAN, server auth) that a test trusts as its own root. For tests and for operators
/// trying a relay out; never what a public client trusts.
pub fn self_signed_der(name: &str, key: &SigningKey, days: i64) -> Vec<u8> {
    let now = unix_now();
    let mut hasher = Sha256::new();
    hasher.update(b"self-signed");
    hasher.update(name.as_bytes());
    hasher.update(now.to_be_bytes());
    let digest = hasher.finalize();
    let mut serial = [0u8; 16];
    serial.copy_from_slice(&digest[..16]);
    serial[0] &= 0x7f;
    let algorithm = seq(&[OID_ECDSA_SHA256.to_vec()]);
    let cn = if name.len() <= MAX_COMMON_NAME { name } else { "self-signed" };
    let subject = seq(&[set(&[seq(&[OID_COMMON_NAME.to_vec(), tlv(0x0c, cn.as_bytes())])])]);
    let day = 24 * 3600;
    let validity = seq(&[time(now - day), time(now + days * day)]);
    let extensions = seq(&[extension(OID_SUBJECT_ALT_NAME, false, san(name)), extension(OID_EXT_KEY_USAGE, false, seq(&[OID_SERVER_AUTH.to_vec()]))]);
    let tbs = seq(&[vec![0xa0, 0x03, 0x02, 0x01, 0x02], uint(&serial), algorithm.clone(), subject.clone(), validity, subject, spki(key), tlv(0xa3, &extensions)]);
    let signature = sign(key, &tbs);
    seq(&[tbs, algorithm, bits(&signature)])
}

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// UTCTime through 2049, as RFC 5280 asks; GeneralizedTime after.
fn time(unix: i64) -> Vec<u8> {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (secs / 3600, secs / 60 % 60, secs % 60);
    if (1950..2050).contains(&y) {
        tlv(0x17, format!("{:02}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z", y % 100).as_bytes())
    } else {
        tlv(0x18, format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z").as_bytes())
    }
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's `days_from_civil`).
pub(crate) fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The inverse of [`days_from_civil`].
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Reads one DER element after another from a slice. Every length is checked against what is left,
/// so a short or lying input ends the walk with `None` rather than a panic.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8]) -> Self {
        Reader { rest: input }
    }

    /// The next element: its tag and its contents.
    fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, rest) = self.rest.split_first()?;
        // Multi-byte tags never occur in the shapes read here.
        if tag & 0x1f == 0x1f {
            return None;
        }
        let (&first, mut rest) = rest.split_first()?;
        let n = match first {
            0..=0x7f => first as usize,
            0x81..=0x84 => {
                let count = (first & 0x7f) as usize;
                if rest.len() < count {
                    return None;
                }
                let (bytes, after) = rest.split_at(count);
                rest = after;
                bytes.iter().fold(0usize, |n, b| (n << 8) | *b as usize)
            }
            // 0x80 is BER's indefinite length, which DER forbids; longer lengths cannot be real.
            _ => return None,
        };
        if rest.len() < n {
            return None;
        }
        let (body, after) = rest.split_at(n);
        self.rest = after;
        Some((tag, body))
    }

    /// The next element, which must have `tag`.
    fn expect(&mut self, tag: u8) -> Option<&'a [u8]> {
        match self.next()? {
            (t, body) if t == tag => Some(body),
            _ => None,
        }
    }
}

/// The two fields of a certificate's `TBSCertificate` read here: the validity's contents, and the
/// whole `SubjectPublicKeyInfo` element.
struct Tbs<'a> {
    /// The serial number's contents, as encoded (a leading zero byte stays).
    serial: &'a [u8],
    validity: &'a [u8],
    spki: &'a [u8],
    /// What follows the key: the optional unique IDs and `[3]` extensions.
    after_spki: &'a [u8],
}

fn tbs(cert: &[u8]) -> Option<Tbs<'_>> {
    let mut outer = Reader::new(cert);
    let certificate = outer.expect(0x30)?;
    let tbs = Reader::new(certificate).expect(0x30)?;
    let mut fields = Reader::new(tbs);
    let (mut tag, mut serial) = fields.next()?;
    if tag == 0xa0 {
        (tag, serial) = fields.next()?;
    }
    // serial
    if tag != 0x02 {
        return None;
    }
    fields.expect(0x30)?; // signature algorithm
    fields.expect(0x30)?; // issuer
    let validity = fields.expect(0x30)?;
    fields.expect(0x30)?; // subject
    let rest = fields.rest;
    fields.expect(0x30)?;
    let spki = &rest[..rest.len() - fields.rest.len()];
    Some(Tbs { serial, validity, spki, after_spki: fields.rest })
}

/// The key a certificate was issued for, as its whole `SubjectPublicKeyInfo` element.
pub(crate) fn cert_spki(cert: &[u8]) -> Option<&[u8]> {
    Some(tbs(cert)?.spki)
}

/// When a certificate stops being valid (its `notAfter`), in Unix seconds. UTCTime and
/// GeneralizedTime, in the `Z` form RFC 5280 requires; `None` for anything that does not read as a
/// certificate. Reads only the outer layers, each length checked, so any input is safe to hand it.
pub fn not_after(cert_der: &[u8]) -> Option<i64> {
    let mut validity = Reader::new(tbs(cert_der)?.validity);
    validity.next()?;
    let (tag, body) = validity.next()?;
    parse_time(tag, body)
}

/// When a certificate starts and stops being valid (`notBefore`, `notAfter`), in Unix seconds.
pub fn validity(cert_der: &[u8]) -> Option<(i64, i64)> {
    let mut validity = Reader::new(tbs(cert_der)?.validity);
    let (tag, body) = validity.next()?;
    let not_before = parse_time(tag, body)?;
    let (tag, body) = validity.next()?;
    Some((not_before, parse_time(tag, body)?))
}

/// The two parts of an ARI certificate identifier (RFC 9773 §4.1): the `keyIdentifier` of the
/// Authority Key Identifier extension, and the serial number's encoded contents. `None` when the
/// certificate has no such extension or does not read.
pub(crate) fn aki_and_serial(cert_der: &[u8]) -> Option<(&[u8], &[u8])> {
    let tbs = tbs(cert_der)?;
    let mut rest = Reader::new(tbs.after_spki);
    while let Some((tag, body)) = rest.next() {
        if tag != 0xa3 {
            continue;
        }
        let mut extensions = Reader::new(Reader::new(body).expect(0x30)?);
        while let Some(extension) = extensions.expect(0x30) {
            let mut fields = Reader::new(extension);
            if fields.expect(0x06)? != OID_AKI {
                continue;
            }
            let (mut tag, mut value) = fields.next()?;
            if tag == 0x01 {
                (tag, value) = fields.next()?;
            }
            if tag != 0x04 {
                return None;
            }
            let mut aki = Reader::new(Reader::new(value).expect(0x30)?);
            while let Some((tag, id)) = aki.next() {
                // keyIdentifier [0] IMPLICIT OCTET STRING.
                if tag == 0x80 && !id.is_empty() && !tbs.serial.is_empty() {
                    return Some((id, tbs.serial));
                }
            }
            return None;
        }
    }
    None
}

const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23];

fn digits(bytes: &[u8]) -> Option<i64> {
    bytes.iter().try_fold(0i64, |n, b| b.is_ascii_digit().then(|| n * 10 + (b - b'0') as i64))
}

fn parse_time(tag: u8, body: &[u8]) -> Option<i64> {
    let (year, rest) = match (tag, body.len()) {
        (0x17, 13) => {
            let yy = digits(&body[..2])?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &body[2..])
        }
        (0x18, 15) => (digits(&body[..4])?, &body[4..]),
        _ => return None,
    };
    if rest[10] != b'Z' {
        return None;
    }
    let month = digits(&rest[0..2])?;
    let day = digits(&rest[2..4])?;
    let hour = digits(&rest[4..6])?;
    let minute = digits(&rest[6..8])?;
    let second = digits(&rest[8..10])?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day < 1 || day > month_days || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        for days in [-1_000_000, -1, 0, 1, 10_957, 18_262, 29_220, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn times_read_back() {
        for unix in [0, 951_782_400, 2_524_607_999, 2_524_608_000, 4_102_444_800] {
            let encoded = time(unix);
            let mut r = Reader::new(&encoded);
            let (tag, body) = r.next().unwrap();
            assert_eq!(parse_time(tag, body), Some(unix), "{unix}");
        }
        assert_eq!(time(2_524_607_999)[0], 0x17, "2049 is UTCTime");
        assert_eq!(time(2_524_608_000)[0], 0x18, "2050 is GeneralizedTime");
    }

    #[test]
    fn bad_times_are_refused() {
        for body in [&b"250230000000Z"[..], b"251301000000Z", b"250101240000Z", b"2501010000000", b"25010100000Z", b"2501a1000000Z"] {
            assert_eq!(parse_time(0x17, body), None, "{:?}", std::str::from_utf8(body));
        }
        assert_eq!(parse_time(0x18, b"20240229000000Z"), Some(1_709_164_800));
        assert_eq!(parse_time(0x18, b"20230229000000Z"), None);
    }
}

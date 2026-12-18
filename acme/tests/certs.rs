//! The DER the crate makes, read back with a walker written apart from it, and its one DER reader
//! (`not_after`) fed what a hostile or broken CA might send.

mod der_walk;

use ari_acme::{challenge_cert_der, csr_der, key_der, needs_renewal, not_after};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};

fn key() -> SigningKey {
    SigningKey::from_slice(&[0x42; 32]).unwrap()
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn verifies(spki: &[u8], signed: &[u8], signature: &[u8]) -> bool {
    let key = VerifyingKey::from_sec1_bytes(der_walk::spki_point(spki).unwrap()).unwrap();
    key.verify(signed, &Signature::from_der(signature).unwrap()).is_ok()
}

#[test]
fn the_csr_reads_back() {
    let key = key();
    let der = csr_der("deck.example.test", &key);
    let csr = der_walk::csr(&der).expect("parses");
    assert_eq!(csr.version, [0]);
    assert_eq!(csr.signature_algorithm, der_walk::OID_ECDSA_SHA256);
    assert_eq!(der_walk::common_name(csr.subject), Some(&b"deck.example.test"[..]));
    assert_eq!(der_walk::spki_point(csr.spki), Some(key.verifying_key().to_encoded_point(false).as_bytes()));
    let [san] = csr.extensions.as_slice() else { panic!("{:?}", csr.extensions) };
    assert_eq!(san.oid, der_walk::OID_SAN);
    assert!(!san.critical);
    assert_eq!(der_walk::general_names(san.value), Some(vec![(0x82, &b"deck.example.test"[..])]));
    assert!(verifies(csr.spki, csr.info, csr.signature), "signed by its own key");
}

#[test]
fn a_long_name_goes_in_the_san_only() {
    let name = format!("{}.example.test", "a".repeat(60));
    let der = csr_der(&name, &key());
    let csr = der_walk::csr(&der).expect("parses");
    assert_eq!(der_walk::common_name(csr.subject), None);
    assert_eq!(der_walk::general_names(csr.extensions[0].value), Some(vec![(0x82, name.as_bytes())]));
}

#[test]
fn the_challenge_certificate_reads_back() {
    let key = key();
    let digest = [0xab; 32];
    let der = challenge_cert_der("deck.example.test", &digest, &key);
    let cert = der_walk::certificate(&der).expect("parses");
    assert_eq!(cert.version, Some(&[0x02, 0x01, 0x02][..]), "v3");
    assert_eq!(cert.signature_algorithm, der_walk::OID_ECDSA_SHA256);
    assert_eq!(cert.issuer, cert.subject, "self-signed");
    assert!(verifies(cert.spki, cert.tbs, cert.signature));
    assert_eq!(der_walk::spki_point(cert.spki), Some(key.verifying_key().to_encoded_point(false).as_bytes()));
    assert_eq!(cert.serial.len(), 16);
    assert_eq!(cert.serial[0] & 0x80, 0, "a positive serial");

    let san = cert.extensions.iter().find(|e| e.oid == der_walk::OID_SAN).expect("SAN");
    assert_eq!(der_walk::general_names(san.value), Some(vec![(0x82, &b"deck.example.test"[..])]));
    let id = cert.extensions.iter().find(|e| e.oid == der_walk::OID_ACME_IDENTIFIER).expect("acmeIdentifier");
    assert!(id.critical);
    assert_eq!(id.value, [&[0x04, 0x20][..], &digest].concat());
    assert_eq!(cert.extensions.len(), 2);

    // Good for a week from a day ago.
    let expires = not_after(&der).unwrap();
    assert!((expires - (now() + 7 * 86_400)).abs() < 60);
    assert_eq!(cert.not_before.tag, 0x17);
}

#[test]
fn the_key_is_sec1() {
    let key = key();
    let der = key_der(&key);
    let outer = der_walk::only(&der).unwrap();
    let parts = der_walk::children(outer.body).unwrap();
    assert_eq!(parts.len(), 4);
    assert_eq!(parts[0].body, [1]);
    assert_eq!(parts[1].body, key.to_bytes().as_slice());
}

/// A small deterministic generator: the same garbage every run, so a failure can be replayed.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u8 {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as u8
    }
}

#[test]
fn not_after_never_panics() {
    let der = challenge_cert_der("deck.example.test", &[1; 32], &key());
    let expected = not_after(&der).unwrap();
    // Every truncation.
    for end in 0..der.len() {
        assert_eq!(not_after(&der[..end]), None, "truncated at {end}");
    }
    // Every byte changed, several ways. Whatever it returns, it returns.
    for at in 0..der.len() {
        for value in [0x00, 0x7f, 0x80, 0x81, 0x84, 0x85, 0xff] {
            let mut bent = der.clone();
            bent[at] = value;
            let _ = not_after(&bent);
        }
    }
    // Lengths that claim more than there is, and indefinite lengths.
    for bad in [&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff][..], &[0x30, 0x80, 0x00, 0x00], &[0x30, 0x88, 1, 2, 3, 4, 5, 6, 7, 8], &[0x1f, 0x01], &[0x30], &[]] {
        assert_eq!(not_after(bad), None);
    }
    // Garbage.
    let mut lcg = Lcg(7);
    for n in 0..2000 {
        let input: Vec<u8> = (0..n % 300).map(|_| lcg.next()).collect();
        let _ = not_after(&input);
    }
    // And the intact certificate still reads.
    assert_eq!(not_after(&der), Some(expected));
}

#[test]
fn renewal_starts_with_thirty_days_left() {
    let day = 86_400;
    let now = 1_800_000_000;
    assert!(!needs_renewal(now + 30 * day, now), "exactly 30 days left");
    assert!(needs_renewal(now + 30 * day - 1, now));
    assert!(!needs_renewal(now + 89 * day, now));
    assert!(needs_renewal(now, now));
    assert!(needs_renewal(now - day, now), "already expired");
    // No overflow at the extremes.
    assert!(needs_renewal(i64::MIN, i64::MAX));
    assert!(!needs_renewal(i64::MAX, i64::MIN));
}

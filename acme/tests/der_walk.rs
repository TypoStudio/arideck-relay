//! A tiny DER walker for the tests and the fake CA, written apart from the crate's own reader so a
//! mistake in one is not repeated in the other. It reads certificates and CSRs into their parts,
//! and refuses anything with a length that does not fit or bytes left over.

#![allow(dead_code)]

#[derive(Clone, Copy, Debug)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub body: &'a [u8],
    /// The whole element: tag, length and body.
    pub raw: &'a [u8],
}

/// One element from the front of `input`, and what follows it.
pub fn one(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let tag = *input.first()?;
    let first = *input.get(1)?;
    let (n, head) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 {
            return None;
        }
        let bytes = input.get(2..2 + count)?;
        (bytes.iter().fold(0usize, |n, b| (n << 8) | *b as usize), 2 + count)
    };
    let end = head.checked_add(n)?;
    let raw = input.get(..end)?;
    Some((Tlv { tag, body: &raw[head..], raw }, &input[end..]))
}

/// Exactly one element, nothing after it.
pub fn only(input: &[u8]) -> Option<Tlv<'_>> {
    match one(input)? {
        (tlv, []) => Some(tlv),
        _ => None,
    }
}

/// All the elements of a constructed value's body.
pub fn children(body: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (tlv, after) = one(rest)?;
        out.push(tlv);
        rest = after;
    }
    Some(out)
}

pub const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
pub const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
pub const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
pub const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
pub const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
pub const OID_EXTENSION_REQUEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
pub const OID_ACME_IDENTIFIER: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x1f];

#[derive(Debug)]
pub struct Extension<'a> {
    pub oid: &'a [u8],
    pub critical: bool,
    /// The contents of `extnValue`'s OCTET STRING.
    pub value: &'a [u8],
}

fn extensions(body: &[u8]) -> Option<Vec<Extension<'_>>> {
    children(body)?
        .into_iter()
        .map(|ext| {
            if ext.tag != 0x30 {
                return None;
            }
            let parts = children(ext.body)?;
            let (oid, critical, value) = match parts.as_slice() {
                [oid, value] => (oid, false, value),
                [oid, flag, value] if flag.tag == 0x01 && flag.body == [0xff] => (oid, true, value),
                _ => return None,
            };
            (oid.tag == 0x06 && value.tag == 0x04).then_some(Extension { oid: oid.body, critical, value: value.body })
        })
        .collect()
}

/// A BIT STRING's bits, when it has no unused bits.
fn bit_string<'a>(tlv: &Tlv<'a>) -> Option<&'a [u8]> {
    match (tlv.tag, tlv.body) {
        (0x03, [0, bits @ ..]) => Some(bits),
        _ => None,
    }
}

/// An EC P-256 `SubjectPublicKeyInfo`'s point (65 bytes, uncompressed).
pub fn spki_point(spki: &[u8]) -> Option<&[u8]> {
    let spki = only(spki)?;
    let parts = children(spki.body)?;
    let [algorithm, key] = parts.as_slice() else { return None };
    let ids = children(algorithm.body)?;
    if ids.len() != 2 || ids[0].body != OID_EC_PUBLIC_KEY || ids[1].body != OID_P256 {
        return None;
    }
    let point = bit_string(key)?;
    (point.len() == 65 && point[0] == 4).then_some(point)
}

/// The Common Name in a `Name`, if it has one.
pub fn common_name(name: &[u8]) -> Option<&[u8]> {
    for rdn in children(only(name)?.body)? {
        for attribute in children(rdn.body)? {
            let parts = children(attribute.body)?;
            if parts.len() == 2 && parts[0].body == OID_COMMON_NAME {
                return Some(parts[1].body);
            }
        }
    }
    None
}

/// Every GeneralName in a SAN extension's value, as (tag, contents).
pub fn general_names(value: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    Some(children(only(value)?.body)?.into_iter().map(|n| (n.tag, n.body)).collect())
}

#[derive(Debug)]
pub struct Certificate<'a> {
    pub tbs: &'a [u8],
    pub version: Option<&'a [u8]>,
    pub serial: &'a [u8],
    pub issuer: &'a [u8],
    pub not_before: Tlv<'a>,
    pub not_after: Tlv<'a>,
    pub subject: &'a [u8],
    pub spki: &'a [u8],
    pub extensions: Vec<Extension<'a>>,
    pub signature_algorithm: &'a [u8],
    pub signature: &'a [u8],
}

pub fn certificate(der: &[u8]) -> Option<Certificate<'_>> {
    let outer = only(der)?;
    let [tbs, algorithm, signature] = children(outer.body)?[..] else { return None };
    let mut fields = children(tbs.body)?.into_iter().peekable();
    let version = match fields.peek() {
        Some(t) if t.tag == 0xa0 => Some(fields.next()?.body),
        _ => None,
    };
    let serial = fields.next()?;
    let inner_algorithm = fields.next()?;
    let issuer = fields.next()?;
    let validity = fields.next()?;
    let subject = fields.next()?;
    let spki = fields.next()?;
    let extensions = match fields.next() {
        Some(t) if t.tag == 0xa3 => self::extensions(only(t.body)?.body)?,
        None => Vec::new(),
        _ => return None,
    };
    if fields.next().is_some() || serial.tag != 0x02 || inner_algorithm.raw != algorithm.raw {
        return None;
    }
    let [not_before, not_after] = children(validity.body)?[..] else { return None };
    Some(Certificate {
        tbs: tbs.raw,
        version,
        serial: serial.body,
        issuer: issuer.raw,
        not_before,
        not_after,
        subject: subject.raw,
        spki: spki.raw,
        extensions,
        signature_algorithm: only(algorithm.body)?.body,
        signature: bit_string(&signature)?,
    })
}

#[derive(Debug)]
pub struct Csr<'a> {
    pub info: &'a [u8],
    pub version: &'a [u8],
    pub subject: &'a [u8],
    pub spki: &'a [u8],
    /// The extensions asked for in `extensionRequest`.
    pub extensions: Vec<Extension<'a>>,
    pub signature_algorithm: &'a [u8],
    pub signature: &'a [u8],
}

pub fn csr(der: &[u8]) -> Option<Csr<'_>> {
    let outer = only(der)?;
    let [info, algorithm, signature] = children(outer.body)?[..] else { return None };
    let [version, subject, spki, attributes] = children(info.body)?[..] else { return None };
    if version.tag != 0x02 || attributes.tag != 0xa0 {
        return None;
    }
    let mut requested = Vec::new();
    for attribute in children(attributes.body)? {
        let [oid, values] = children(attribute.body)?[..] else { return None };
        if oid.body == OID_EXTENSION_REQUEST {
            requested = extensions(only(values.body)?.body)?;
        }
    }
    Some(Csr {
        info: info.raw,
        version: version.body,
        subject: subject.raw,
        spki: spki.raw,
        extensions: requested,
        signature_algorithm: only(algorithm.body)?.body,
        signature: bit_string(&signature)?,
    })
}

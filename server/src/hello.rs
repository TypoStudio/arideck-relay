//! The TLS ClientHello, read only far enough to route: the server name (SNI) and
//! the ALPN list. The relay holds no certificate and decrypts nothing; it reads the one plaintext
//! message a TLS client sends first, then passes every byte, the hello included, to the host.
//!
//! The hello comes from anyone on the internet, so reading it is bounded (by a byte budget that counts
//! record headers too), strict about every length, and never panics. The hello may arrive in several
//! TLS records and those in several TCP reads; [`Assembler`] takes bytes as they come and says how many
//! more it wants, so the reader never reads past the hello (what follows is the host's to read).
//!
//! Strictness, where TLS leaves a choice:
//! - every record of the hello is a handshake record (type 22) of version 3.x, 1–16384 bytes long;
//! - the hello ends exactly at the end of a record (nothing else rides in its last record);
//! - an extension type appears at most once;
//! - the server name list holds exactly one entry, of type `host_name`, of printable ASCII. RFC 6066
//!   forbids two names of one type and no client sends another type, so anything else is refused
//!   rather than guessed at.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

/// What a TLS record header is: type, version, length.
const HEADER: usize = 5;
const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
/// The largest record TLS allows (2^14 bytes of plaintext).
const RECORD_MAX: usize = 16 * 1024;
const EXT_SERVER_NAME: u16 = 0;
const EXT_ALPN: u16 = 16;
const HOST_NAME: u8 = 0;

/// The default budget for a whole hello, headers included.
pub const HELLO_MAX: usize = 16 * 1024;

/// What routing needs of a ClientHello.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// The SNI `host_name` as sent (ASCII, not yet lowercased); `None` when the client sent none.
    pub server_name: Option<String>,
    /// The ALPN protocol names in the client's order; empty when it sent none.
    pub alpn: Vec<Vec<u8>>,
}

/// Where a hello stands after some bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Not complete yet: [`Assembler::need`] says how many more bytes may be read.
    More,
    /// Complete. Nothing after it has been taken.
    Done(Hello),
    /// Not a ClientHello we take; the connection is to be dropped.
    Bad(&'static str),
}

/// Puts a ClientHello together from records that arrive in pieces.
#[derive(Debug)]
pub struct Assembler {
    max: usize,
    /// Bytes taken so far, headers included.
    seen: usize,
    header: [u8; HEADER],
    header_len: usize,
    /// Bytes of the current record's body still to come; 0 between records.
    body_left: usize,
    /// The handshake message's bytes, from the records' bodies.
    message: Vec<u8>,
    finished: bool,
}

impl Assembler {
    /// An assembler that refuses a hello over `max` bytes in all.
    pub fn new(max: usize) -> Assembler {
        Assembler { max, seen: 0, header: [0; HEADER], header_len: 0, body_left: 0, message: Vec::new(), finished: false }
    }

    /// How many bytes may be read next without going past the hello: the rest of a record header,
    /// or the rest of a record's body. At least 1 until the hello is done.
    pub fn need(&self) -> usize {
        if self.body_left > 0 {
            self.body_left
        } else {
            HEADER - self.header_len
        }
    }

    /// Takes bytes. Returns how many were taken and where the hello stands; the bytes not taken
    /// (only after `Done` or `Bad`) are not the hello's.
    pub fn feed(&mut self, bytes: &[u8]) -> (usize, Step) {
        if self.finished {
            return (0, Step::Bad("bytes after the hello was read"));
        }
        let mut at = 0;
        while at < bytes.len() {
            if self.body_left == 0 {
                let n = (HEADER - self.header_len).min(bytes.len() - at);
                self.header[self.header_len..self.header_len + n].copy_from_slice(&bytes[at..at + n]);
                self.header_len += n;
                at += n;
                if self.header_len < HEADER {
                    continue;
                }
                self.header_len = 0;
                let len = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                if self.header[0] != HANDSHAKE {
                    return self.fail(at, "not a handshake record");
                }
                if self.header[1] != 3 {
                    return self.fail(at, "not a TLS record version");
                }
                if len == 0 || len > RECORD_MAX {
                    return self.fail(at, "a record of a length TLS does not allow");
                }
                self.seen += HEADER;
                if self.seen + len > self.max {
                    return self.fail(at, "a hello over the limit");
                }
                self.body_left = len;
            } else {
                let n = self.body_left.min(bytes.len() - at);
                self.message.extend_from_slice(&bytes[at..at + n]);
                self.body_left -= n;
                self.seen += n;
                at += n;
                if self.message.len() < 4 {
                    continue;
                }
                if self.message[0] != CLIENT_HELLO {
                    return self.fail(at, "not a ClientHello");
                }
                let whole = 4 + u32::from_be_bytes([0, self.message[1], self.message[2], self.message[3]]) as usize;
                if whole > self.max {
                    return self.fail(at, "a hello over the limit");
                }
                if self.message.len() > whole {
                    return self.fail(at, "bytes after the hello in its record");
                }
                if self.message.len() == whole && self.body_left == 0 {
                    self.finished = true;
                    return match parse_client_hello(&self.message[4..]) {
                        Ok(hello) => (at, Step::Done(hello)),
                        Err(why) => (at, Step::Bad(why)),
                    };
                }
            }
        }
        (at, Step::More)
    }

    fn fail(&mut self, at: usize, why: &'static str) -> (usize, Step) {
        self.finished = true;
        (at, Step::Bad(why))
    }
}

/// A hello from the start of `bytes`, and how many bytes it took. `Step::More` when `bytes` ends
/// before the hello does.
pub fn parse(bytes: &[u8], max: usize) -> (usize, Step) {
    Assembler::new(max).feed(bytes)
}

/// Reads a hello whose first byte (`0x16`) was already read, never reading past it. Returns the
/// hello and every byte read, the first included, for the host. The caller bounds the time.
pub async fn read<R: AsyncRead + Unpin>(r: &mut R, first: u8, max: usize) -> io::Result<(Hello, Vec<u8>)> {
    let mut assembler = Assembler::new(max);
    let mut raw = vec![first];
    let mut step = assembler.feed(&raw).1;
    let mut buf = [0u8; 4096];
    loop {
        match step {
            Step::Done(hello) => return Ok((hello, raw)),
            Step::Bad(why) => return Err(io::Error::new(io::ErrorKind::InvalidData, why)),
            Step::More => {}
        }
        let want = assembler.need().min(buf.len());
        let n = r.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        raw.extend_from_slice(&buf[..n]);
        step = assembler.feed(&buf[..n]).1;
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if n > self.bytes.len() {
            return Err("a length past the end");
        }
        let (out, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, &'static str> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    /// A vector with a one-byte length.
    fn vec8(&mut self) -> Result<&'a [u8], &'static str> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    /// A vector with a two-byte length.
    fn vec16(&mut self) -> Result<&'a [u8], &'static str> {
        let n = self.u16()? as usize;
        self.take(n)
    }
    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// The body of a ClientHello (after its 4-byte handshake header).
fn parse_client_hello(body: &[u8]) -> Result<Hello, &'static str> {
    let mut r = Reader { bytes: body };
    let version = r.u16()?;
    if version >> 8 != 3 {
        return Err("not a TLS version");
    }
    r.take(32)?;
    if r.vec8()?.len() > 32 {
        return Err("a session id over 32 bytes");
    }
    let suites = r.vec16()?;
    if suites.is_empty() || suites.len() % 2 != 0 {
        return Err("a cipher suite list of a bad length");
    }
    if r.vec8()?.is_empty() {
        return Err("no compression method");
    }
    let mut hello = Hello { server_name: None, alpn: Vec::new() };
    if r.is_empty() {
        // A hello without extensions (TLS 1.0–1.2 allow it): no name, so no route.
        return Ok(hello);
    }
    let mut extensions = Reader { bytes: r.vec16()? };
    if !r.is_empty() {
        return Err("bytes after the extensions");
    }
    let mut seen: Vec<u16> = Vec::new();
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vec16()?;
        if seen.contains(&kind) {
            return Err("an extension twice");
        }
        seen.push(kind);
        match kind {
            EXT_SERVER_NAME => hello.server_name = Some(server_name(data)?),
            EXT_ALPN => hello.alpn = alpn(data)?,
            _ => {}
        }
    }
    Ok(hello)
}

/// The `server_name` extension: exactly one `host_name`.
fn server_name(data: &[u8]) -> Result<String, &'static str> {
    let mut outer = Reader { bytes: data };
    let mut list = Reader { bytes: outer.vec16()? };
    if !outer.is_empty() {
        return Err("bytes after the server name list");
    }
    if list.u8()? != HOST_NAME {
        return Err("a server name that is not a host name");
    }
    let name = list.vec16()?;
    if !list.is_empty() {
        return Err("more than one server name");
    }
    if name.is_empty() || !name.iter().all(|c| c.is_ascii_graphic()) {
        return Err("a host name that is not printable ASCII");
    }
    Ok(String::from_utf8_lossy(name).into_owned())
}

/// The ALPN extension: one or more non-empty names.
fn alpn(data: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
    let mut outer = Reader { bytes: data };
    let mut list = Reader { bytes: outer.vec16()? };
    if !outer.is_empty() {
        return Err("bytes after the ALPN list");
    }
    let mut names = Vec::new();
    while !list.is_empty() {
        let name = list.vec8()?;
        if name.is_empty() {
            return Err("an empty ALPN name");
        }
        names.push(name.to_vec());
    }
    if names.is_empty() {
        return Err("an empty ALPN list");
    }
    Ok(names)
}

/// The label a server name asks for: `<label>.<suffix>`, compared in lower case, one trailing dot
/// allowed. `suffix` is lower case already (the config makes it so). `None` for any other name —
/// another domain, a deeper name, an IP literal.
pub fn label_of(server_name: &str, suffix: &str) -> Option<String> {
    let name = server_name.to_ascii_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    let label = name.strip_suffix(suffix)?.strip_suffix('.')?;
    ari_relay_proto::frame::valid_label(label).then(|| label.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn u16be(n: usize) -> [u8; 2] {
        (n as u16).to_be_bytes()
    }

    fn ext(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_be_bytes().to_vec();
        out.extend_from_slice(&u16be(data.len()));
        out.extend_from_slice(data);
        out
    }

    fn sni_ext(names: &[(u8, &[u8])]) -> Vec<u8> {
        let mut list = Vec::new();
        for (kind, name) in names {
            list.push(*kind);
            list.extend_from_slice(&u16be(name.len()));
            list.extend_from_slice(name);
        }
        let mut data = u16be(list.len()).to_vec();
        data.extend_from_slice(&list);
        ext(EXT_SERVER_NAME, &data)
    }

    fn alpn_ext(names: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for name in names {
            list.push(name.len() as u8);
            list.extend_from_slice(name);
        }
        let mut data = u16be(list.len()).to_vec();
        data.extend_from_slice(&list);
        ext(EXT_ALPN, &data)
    }

    /// A ClientHello's handshake message, shaped like a browser's: TLS 1.3 offered through
    /// supported_versions, a session id, a few suites, then the extensions given.
    fn message(extensions: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend((0..32).map(|i| i as u8));
        body.push(32);
        body.extend([0xab; 32]);
        let suites = [0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b];
        body.extend_from_slice(&u16be(suites.len()));
        body.extend_from_slice(&suites);
        body.extend([1, 0]);
        let mut exts: Vec<u8> = Vec::new();
        for e in extensions {
            exts.extend_from_slice(e);
        }
        body.extend_from_slice(&u16be(exts.len()));
        body.extend_from_slice(&exts);
        let mut out = vec![CLIENT_HELLO];
        out.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        out.extend_from_slice(&body);
        out
    }

    /// The usual extensions: SNI, a group list, supported_versions, ALPN, padding.
    pub(crate) fn browser_extensions(name: &str) -> Vec<Vec<u8>> {
        vec![
            sni_ext(&[(HOST_NAME, name.as_bytes())]),
            ext(10, &[0, 4, 0, 0x1d, 0, 0x17]),
            ext(43, &[4, 3, 4, 3, 3]),
            alpn_ext(&[b"h2", b"http/1.1", b"acme-tls/1"]),
            ext(21, &[0; 40]),
        ]
    }

    /// `message` cut into records of at most `size` bytes each.
    fn records(message: &[u8], size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in message.chunks(size) {
            out.extend([HANDSHAKE, 3, 1]);
            out.extend_from_slice(&u16be(chunk.len()));
            out.extend_from_slice(chunk);
        }
        out
    }

    pub(crate) fn client_hello(name: &str) -> Vec<u8> {
        records(&message(&browser_extensions(name)), RECORD_MAX)
    }

    fn done(bytes: &[u8]) -> Hello {
        match parse(bytes, HELLO_MAX) {
            (n, Step::Done(hello)) if n == bytes.len() => hello,
            other => panic!("not a hello: {other:?}"),
        }
    }

    fn bad(bytes: &[u8]) -> &'static str {
        match parse(bytes, HELLO_MAX) {
            (_, Step::Bad(why)) => why,
            other => panic!("taken: {other:?}"),
        }
    }

    #[test]
    fn a_browser_hello_gives_its_name_and_protocols() {
        let hello = done(&client_hello("crm.deck.example.com"));
        assert_eq!(hello.server_name.as_deref(), Some("crm.deck.example.com"));
        assert_eq!(hello.alpn, vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"acme-tls/1".to_vec()]);
    }

    #[test]
    fn a_hello_in_several_records_and_reads_is_the_same_hello() {
        let whole = done(&client_hello("crm.deck.example.com"));
        let msg = message(&browser_extensions("crm.deck.example.com"));
        for size in [1, 7, 50, msg.len() / 2, msg.len() / 3 + 1] {
            let bytes = records(&msg, size);
            assert_eq!(done(&bytes), whole, "records of {size}");
            // The same bytes fed in reads of every few sizes.
            for step in [1, 2, 3, 5, 64, 1000] {
                let mut a = Assembler::new(HELLO_MAX);
                let mut result = Step::More;
                let mut taken = 0;
                for chunk in bytes.chunks(step) {
                    assert_eq!(result, Step::More);
                    assert!(a.need() >= 1);
                    let (n, s) = a.feed(chunk);
                    taken += n;
                    result = s;
                }
                assert_eq!(result, Step::Done(whole.clone()), "records of {size}, reads of {step}");
                assert_eq!(taken, bytes.len());
            }
        }
    }

    #[tokio::test]
    async fn the_reader_stops_at_the_end_of_the_hello() {
        let hello = records(&message(&browser_extensions("crm.deck.example.com")), 100);
        let mut sent = hello.clone();
        sent.extend_from_slice(b"\x14\x03\x03\x00\x01\x01 and what follows is the host's");
        let (mut a, mut b) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            // Odd write sizes so reads end at arbitrary places.
            for chunk in sent.chunks(13) {
                a.write_all(chunk).await.unwrap();
            }
            a
        });
        let mut first = [0u8; 1];
        b.read_exact(&mut first).await.unwrap();
        let (got, raw) = read(&mut b, first[0], HELLO_MAX).await.unwrap();
        assert_eq!(got.server_name.as_deref(), Some("crm.deck.example.com"));
        assert_eq!(raw, hello);
        let _a = writer.await.unwrap();
        let mut rest = vec![0u8; 6];
        b.read_exact(&mut rest).await.unwrap();
        assert_eq!(rest, b"\x14\x03\x03\x00\x01\x01");
    }

    #[test]
    fn a_hello_without_a_name_has_none() {
        let bytes = records(&message(&[alpn_ext(&[b"h2"])]), RECORD_MAX);
        assert_eq!(done(&bytes).server_name, None);
        let bare = {
            // No extensions block at all.
            let mut m = message(&[]);
            m.truncate(m.len() - 2);
            let len = (m.len() - 4) as u32;
            m[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
            records(&m, RECORD_MAX)
        };
        assert_eq!(done(&bare), Hello { server_name: None, alpn: vec![] });
    }

    #[test]
    fn names_that_are_not_ours_have_no_label() {
        let suffix = "deck.example.com";
        assert_eq!(label_of("crm.deck.example.com", suffix).as_deref(), Some("crm"));
        assert_eq!(label_of("CRM.Deck.Example.COM.", suffix).as_deref(), Some("crm"));
        for name in [
            "deck.example.com",
            ".deck.example.com",
            "a.b.deck.example.com",
            "crmdeck.example.com",
            "crm.deck.example.com..",
            "crm.other.com",
            "192.0.2.1",
            "1.2.3.4.deck.example.com",
            "-crm.deck.example.com",
            "crm_1.deck.example.com",
            "[::1]",
        ] {
            assert_eq!(label_of(name, suffix), None, "{name}");
        }
        // An IP literal reads as a hello, and has no label.
        let hello = done(&records(&message(&[sni_ext(&[(HOST_NAME, b"192.0.2.1")])]), RECORD_MAX));
        assert_eq!(label_of(hello.server_name.as_deref().unwrap(), suffix), None);
    }

    #[test]
    fn two_names_or_another_kind_of_name_are_refused() {
        let two = sni_ext(&[(HOST_NAME, b"crm.deck.example.com"), (HOST_NAME, b"other.deck.example.com")]);
        assert_eq!(bad(&records(&message(&[two]), RECORD_MAX)), "more than one server name");
        let other = sni_ext(&[(1, b"crm.deck.example.com")]);
        assert_eq!(bad(&records(&message(&[other]), RECORD_MAX)), "a server name that is not a host name");
        let binary = sni_ext(&[(HOST_NAME, b"crm\0.deck.example.com")]);
        assert!(bad(&records(&message(&[binary]), RECORD_MAX)).contains("ASCII"));
        let twice = vec![sni_ext(&[(HOST_NAME, b"a.deck.example.com")]), sni_ext(&[(HOST_NAME, b"b.deck.example.com")])];
        assert_eq!(bad(&records(&message(&twice), RECORD_MAX)), "an extension twice");
    }

    #[test]
    fn lengths_that_overrun_are_refused() {
        let good = message(&browser_extensions("crm.deck.example.com"));
        // The SNI name's own length, claimed one byte longer than it is: the parse of the list
        // runs past the end of its extension.
        let mut m = good.clone();
        let name_at = m.windows(20).position(|w| w == b"crm.deck.example.com").unwrap();
        m[name_at - 1] += 1;
        assert!(matches!(parse(&records(&m, RECORD_MAX), HELLO_MAX).1, Step::Bad(_)));
        // The extensions block claimed longer than the message.
        let mut m = good.clone();
        let ext_len_at = 4 + 2 + 32 + 1 + 32 + 2 + 8 + 2;
        m[ext_len_at] = 0xff;
        assert!(matches!(parse(&records(&m, RECORD_MAX), HELLO_MAX).1, Step::Bad(_)));
        // A handshake length past what the records hold: never complete, so never taken.
        let mut m = good.clone();
        m[3] = m[3].wrapping_add(1);
        let bytes = records(&m, RECORD_MAX);
        assert!(!matches!(parse(&bytes, HELLO_MAX).1, Step::Done(_)));
        // A handshake length shorter than the record: bytes after the hello.
        let mut m = good;
        m[3] -= 1;
        assert_eq!(bad(&records(&m, RECORD_MAX)), "bytes after the hello in its record");
    }

    #[test]
    fn a_cut_hello_is_never_taken() {
        let bytes = records(&message(&browser_extensions("crm.deck.example.com")), 40);
        for cut in 0..bytes.len() {
            let (n, step) = parse(&bytes[..cut], HELLO_MAX);
            assert_eq!(step, Step::More, "cut at {cut}");
            assert_eq!(n, cut);
        }
    }

    #[test]
    fn an_oversized_hello_is_refused() {
        let padding = ext(21, &vec![0; HELLO_MAX]);
        let mut exts = browser_extensions("crm.deck.example.com");
        exts.push(padding);
        let bytes = records(&message(&exts), RECORD_MAX);
        assert_eq!(bad(&bytes), "a hello over the limit");
        // Refused on the first record already: the declared length says it is too large.
        assert_eq!(bad(&bytes[..HEADER + 4]), "a hello over the limit");
        // A budget counts the record headers too: a hello in one-byte records costs six times.
        let small = records(&message(&browser_extensions("crm.deck.example.com")), 1);
        assert!(matches!(parse(&small, small.len()).1, Step::Done(_)));
        assert_eq!(parse(&small, small.len() - 1).1, Step::Bad("a hello over the limit"));
    }

    #[test]
    fn records_of_another_type_or_version_are_refused() {
        let mut bytes = client_hello("crm.deck.example.com");
        bytes[0] = 23;
        assert_eq!(bad(&bytes), "not a handshake record");
        let mut bytes = client_hello("crm.deck.example.com");
        bytes[1] = 2;
        assert_eq!(bad(&bytes), "not a TLS record version");
        assert_eq!(bad(&[HANDSHAKE, 3, 1, 0, 0]), "a record of a length TLS does not allow");
        assert_eq!(bad(&[HANDSHAKE, 3, 1, 0x40, 1]), "a record of a length TLS does not allow");
        let mut bytes = client_hello("crm.deck.example.com");
        bytes[HEADER] = 2;
        assert_eq!(bad(&bytes), "not a ClientHello");
    }

    /// Every single-byte change of a good hello (to a few telling values and its neighbours) is
    /// read without a panic, and anything taken is still a hello of sane shape.
    #[test]
    fn every_single_byte_change_is_read_without_panicking() {
        for bytes in [client_hello("crm.deck.example.com"), records(&message(&browser_extensions("crm.deck.example.com")), 33)] {
            for at in 0..bytes.len() {
                let original = bytes[at];
                for value in [0u8, 1, 0x7f, 0x80, 0xff, original.wrapping_add(1), original.wrapping_sub(1)] {
                    let mut changed = bytes.clone();
                    changed[at] = value;
                    if let (n, Step::Done(hello)) = parse(&changed, HELLO_MAX) {
                        assert!(n <= changed.len());
                        if let Some(name) = hello.server_name {
                            assert!(name.bytes().all(|c| c.is_ascii_graphic()));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn an_assembler_takes_nothing_after_it_is_done() {
        let bytes = client_hello("crm.deck.example.com");
        let mut a = Assembler::new(HELLO_MAX);
        assert!(matches!(a.feed(&bytes).1, Step::Done(_)));
        assert!(matches!(a.feed(b"x"), (0, Step::Bad(_))));
    }
}

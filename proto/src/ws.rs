//! The WebSocket outer layer (RFC 6455): how a host's tunnel and
//! a share guest reach the relay through firewalls and proxies that pass only HTTPS on 443.
//!
//! It is a byte pipe, nothing more: the relay's own TLS is under it, and over it run the same Noise
//! channels as before (the relay's key pinned), so neither the TLS nor this layer is trusted for
//! anything but getting through. Binary messages carry the bytes; how they are cut into frames and
//! messages means nothing. Only what this needs is taken: no extensions (no compression), no text,
//! a subprotocol of its own ([`PROTOCOL`]), no `Origin` (a browser's page cannot use it).
//!
//! Everything from the other side is untrusted and bounded: the upgrade's head ([`HEAD_MAX`]), each
//! frame ([`FRAME_MAX`]; control frames 125 bytes, never fragmented), masking as the RFC says (a
//! client's frames masked, a server's not), the order of fragments. Anything else closes the pipe
//! (with a close frame, `1002`). Pings are answered. The caller bounds the time of the upgrade.

use std::io;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, watch};

/// The subprotocol both sides name: the relay's wire, version 1.
pub const PROTOCOL: &str = "ari-relay.v1";
/// A host's tunnel.
pub const PATH_TUNNEL: &str = "/v1/tunnel";
/// A share guest.
pub const PATH_JOIN: &str = "/v1/join";
/// The most an upgrade request's or response's head may be.
pub const HEAD_MAX: usize = 8 * 1024;
/// The most one frame may carry. The deck sends at most 16 KiB at a time.
pub const FRAME_MAX: usize = 64 * 1024;
const CONTROL_MAX: usize = 125;
const HEADERS_MAX: usize = 32;
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// How long a closed pipe waits for the other side's close frame before it lets the connection go.
const CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
/// What is read from the network at a time.
const READ_BUF: usize = 16 * 1024;

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// Why an upgrade was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The head did not end within [`HEAD_MAX`].
    TooLarge,
    /// Not an HTTP/1.1 WebSocket upgrade of this kind.
    Malformed,
    /// A path the relay does not serve.
    NotFound,
    /// A browser's page (`Origin`), or a name that is not the relay's.
    Forbidden,
    /// Not WebSocket version 13.
    Version,
    /// The connection ended (or failed) first.
    Ended,
}

impl Refused {
    fn status(self) -> &'static str {
        match self {
            Refused::TooLarge => "431 Request Header Fields Too Large",
            Refused::Malformed | Refused::Ended => "400 Bad Request",
            Refused::NotFound => "404 Not Found",
            Refused::Forbidden => "403 Forbidden",
            Refused::Version => "426 Upgrade Required\r\nSec-WebSocket-Version: 13",
        }
    }
}

/// Which end of the pipe this is: a client masks what it sends and must get unmasked frames; a
/// server the other way round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

/// Reads a head (up to the blank line), at most [`HEAD_MAX`]: the head, and what came after it.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(Vec<u8>, Vec<u8>), Refused> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Ok((buf, rest));
        }
        if buf.len() >= HEAD_MAX {
            return Err(Refused::TooLarge);
        }
        let room = (HEAD_MAX + 4 - buf.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..room]).await.map_err(|_| Refused::Ended)?;
        if n == 0 {
            return Err(Refused::Ended);
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > HEAD_MAX && find(&buf, b"\r\n\r\n").is_none_or(|end| end + 4 > HEAD_MAX) {
            return Err(Refused::TooLarge);
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn header<'a>(headers: &'a [httparse::Header<'a>], name: &str) -> Option<&'a str> {
    let mut found = headers.iter().filter(|h| h.name.eq_ignore_ascii_case(name));
    let first = found.next()?;
    // A header the upgrade depends on, given twice, is not taken.
    if found.next().is_some() {
        return None;
    }
    std::str::from_utf8(first.value).ok().map(str::trim)
}

fn has_token(value: Option<&str>, token: &str) -> bool {
    value.is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

/// `Sec-WebSocket-Accept` for a key.
pub fn accept_value(key: &str) -> String {
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, format!("{key}{GUID}").as_bytes());
    STANDARD.encode(digest.as_ref())
}

/// The relay's side of the upgrade: reads the request and answers it — `101` and a pipe, or an
/// error status and the reason. `host`, when given, is the only name the request may be for (the
/// relay's own); `paths` are the paths it serves. The caller bounds the time.
pub async fn accept<S>(mut stream: S, host: Option<&str>, paths: &[&str]) -> Result<(String, DuplexStream), Refused>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let answered = match read_head(&mut stream).await {
        Ok((head, rest)) => match check_request(&head, host, paths) {
            Ok((path, key)) => Ok((path, key, rest)),
            Err(why) => Err(why),
        },
        Err(why) => Err(why),
    };
    match answered {
        Ok((path, key, rest)) => {
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: {PROTOCOL}\r\n\r\n",
                accept_value(&key)
            );
            stream.write_all(response.as_bytes()).await.map_err(|_| Refused::Ended)?;
            stream.flush().await.map_err(|_| Refused::Ended)?;
            Ok((path, pipe(stream, rest, Side::Server)))
        }
        Err(why) => {
            if why != Refused::Ended {
                let response = format!("HTTP/1.1 {}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", why.status());
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
            Err(why)
        }
    }
}

/// The path and the key of an upgrade request, or why it is not one this relay takes.
fn check_request(head: &[u8], host: Option<&str>, paths: &[&str]) -> Result<(String, String), Refused> {
    let mut headers = [httparse::EMPTY_HEADER; HEADERS_MAX];
    let mut request = httparse::Request::new(&mut headers);
    match request.parse(head) {
        Ok(httparse::Status::Complete(n)) if n == head.len() => {}
        _ => return Err(Refused::Malformed),
    }
    if request.method != Some("GET") || request.version != Some(1) {
        return Err(Refused::Malformed);
    }
    let path = request.path.ok_or(Refused::Malformed)?;
    let headers = request.headers;
    // A browser's page names where it comes from; the relay is not for pages.
    if headers.iter().any(|h| h.name.eq_ignore_ascii_case("origin")) {
        return Err(Refused::Forbidden);
    }
    if let Some(name) = host {
        let given = header(headers, "host").ok_or(Refused::Malformed)?;
        let given = given.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(given, |(h, _)| h);
        if !given.eq_ignore_ascii_case(name) {
            return Err(Refused::Forbidden);
        }
    }
    if !paths.contains(&path) {
        return Err(Refused::NotFound);
    }
    if !has_token(header(headers, "upgrade"), "websocket") || !has_token(header(headers, "connection"), "upgrade") {
        return Err(Refused::Malformed);
    }
    if header(headers, "sec-websocket-version") != Some("13") {
        return Err(Refused::Version);
    }
    let key = header(headers, "sec-websocket-key").ok_or(Refused::Malformed)?;
    if STANDARD.decode(key).map_or(true, |k| k.len() != 16) {
        return Err(Refused::Malformed);
    }
    if !has_token(header(headers, "sec-websocket-protocol"), PROTOCOL) {
        return Err(Refused::Malformed);
    }
    Ok((path.to_string(), key.to_string()))
}

/// A client's side: asks `host` for an upgrade at `path` and checks the answer. The caller bounds
/// the time.
pub async fn connect<S>(mut stream: S, host: &str, path: &str) -> io::Result<DuplexStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| io::Error::other(e.to_string()))?;
    let key = STANDARD.encode(nonce);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {PROTOCOL}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    let refused = |what: &str| io::Error::new(io::ErrorKind::ConnectionRefused, format!("the relay did not take the WebSocket: {what}"));
    let (head, rest) = read_head(&mut stream).await.map_err(|why| refused(&format!("{why:?}")))?;
    let mut headers = [httparse::EMPTY_HEADER; HEADERS_MAX];
    let mut response = httparse::Response::new(&mut headers);
    match response.parse(&head) {
        Ok(httparse::Status::Complete(n)) if n == head.len() => {}
        _ => return Err(refused("not an HTTP response")),
    }
    if response.code != Some(101) {
        return Err(refused(&format!("status {}", response.code.unwrap_or(0))));
    }
    let headers = response.headers;
    if !has_token(header(headers, "upgrade"), "websocket") || !has_token(header(headers, "connection"), "upgrade") {
        return Err(refused("no upgrade"));
    }
    if header(headers, "sec-websocket-accept") != Some(accept_value(&key).as_str()) {
        return Err(refused("a wrong accept value"));
    }
    if header(headers, "sec-websocket-protocol") != Some(PROTOCOL) {
        return Err(refused("another protocol"));
    }
    // None was asked for, so none may be in use.
    if headers.iter().any(|h| h.name.eq_ignore_ascii_case("sec-websocket-extensions")) {
        return Err(refused("an extension"));
    }
    Ok(pipe(stream, rest, Side::Client))
}

/// A frame's header (and, for a client, its mask).
fn frame_head(opcode: u8, len: usize, mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut head = Vec::with_capacity(14);
    head.push(0x80 | opcode);
    let masked = if mask.is_some() { 0x80 } else { 0 };
    if len < 126 {
        head.push(masked | len as u8);
    } else if len <= u16::MAX as usize {
        head.push(masked | 126);
        head.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        head.push(masked | 127);
        head.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if let Some(mask) = mask {
        head.extend_from_slice(&mask);
    }
    head
}

/// One whole frame as `side` sends it.
pub fn encode(side: Side, opcode: u8, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mask = match side {
        Side::Client => {
            let mut m = [0u8; 4];
            getrandom::fill(&mut m).map_err(|e| io::Error::other(e.to_string()))?;
            Some(m)
        }
        Side::Server => None,
    };
    let mut out = frame_head(opcode, payload.len(), mask);
    let start = out.len();
    out.extend_from_slice(payload);
    if let Some(mask) = mask {
        for (i, b) in out[start..].iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok(out)
}

/// What the reader hands the writer.
enum Said {
    Pong(Vec<u8>),
    /// The other side closed (or broke the rules: `1002`): answer with this code and stop.
    Close(u16),
}

/// One frame from the other side, checked.
struct Frame {
    fin: bool,
    opcode: u8,
    payload: Vec<u8>,
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, side: Side) -> Result<Frame, u16> {
    let mut head = [0u8; 2];
    r.read_exact(&mut head).await.map_err(|_| 1006u16)?;
    let fin = head[0] & 0x80 != 0;
    if head[0] & 0x70 != 0 {
        // No extension was agreed, so no reserved bit may be set.
        return Err(1002);
    }
    let opcode = head[0] & 0x0F;
    let masked = head[1] & 0x80 != 0;
    if masked != (side == Side::Server) {
        return Err(1002);
    }
    let len = match head[1] & 0x7F {
        126 => {
            let mut l = [0u8; 2];
            r.read_exact(&mut l).await.map_err(|_| 1006u16)?;
            u16::from_be_bytes(l) as u64
        }
        127 => {
            let mut l = [0u8; 8];
            r.read_exact(&mut l).await.map_err(|_| 1006u16)?;
            u64::from_be_bytes(l)
        }
        n => n as u64,
    };
    let control = opcode & 0x8 != 0;
    match opcode {
        OP_CONTINUATION | OP_BINARY => {}
        OP_CLOSE | OP_PING | OP_PONG => {}
        // Text, and every opcode the RFC leaves reserved.
        _ => return Err(if opcode == OP_TEXT { 1003 } else { 1002 }),
    }
    if control && (!fin || len > CONTROL_MAX as u64) {
        return Err(1002);
    }
    if len > FRAME_MAX as u64 {
        return Err(1009);
    }
    let mut mask = [0u8; 4];
    if masked {
        r.read_exact(&mut mask).await.map_err(|_| 1006u16)?;
    }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload).await.map_err(|_| 1006u16)?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok(Frame { fin, opcode, payload })
}

/// The pipe over an upgraded connection: the returned end's bytes go out as binary frames, and the
/// other side's binary messages come in as bytes. Either end closing closes the other.
fn pipe<S>(stream: S, already: Vec<u8>, side: Side) -> DuplexStream
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (local, remote) = tokio::io::duplex(FRAME_MAX);
    let (sr, sw) = tokio::io::split(stream);
    let (rr, rw) = tokio::io::split(remote);
    let (said_tx, said_rx) = mpsc::channel::<Said>(4);
    let (closing_tx, closing_rx) = watch::channel(false);
    tokio::spawn(reader(std::io::Cursor::new(already).chain(sr), rw, side, said_tx, closing_rx));
    tokio::spawn(writer(sw, rr, side, said_rx, closing_tx));
    local
}

/// The other side's frames, in: binary bytes to the local end, pings answered, a close answered.
async fn reader<R, W>(mut from: R, mut to: W, side: Side, said: mpsc::Sender<Said>, mut closing: watch::Receiver<bool>)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut in_message = false;
    let ended = async {
        loop {
            let frame = match read_frame(&mut from, side).await {
                Ok(f) => f,
                Err(code) => return code,
            };
            match frame.opcode {
                OP_BINARY | OP_CONTINUATION => {
                    // A continuation only within a message; a new message only after the last ended.
                    if (frame.opcode == OP_CONTINUATION) != in_message {
                        return 1002;
                    }
                    in_message = !frame.fin;
                    if !frame.payload.is_empty() && to.write_all(&frame.payload).await.is_err() {
                        return 1001;
                    }
                }
                OP_PING => {
                    let _ = said.send(Said::Pong(frame.payload)).await;
                }
                OP_PONG => {}
                // OP_CLOSE: the other side is done.
                _ => return 1000,
            }
        }
    };
    // Once this side has sent its close, the other side's close is waited for only so long.
    let limit = async {
        let _ = closing.wait_for(|c| *c).await;
        tokio::time::sleep(CLOSE_WAIT).await;
    };
    let code = tokio::select! {
        code = ended => code,
        _ = limit => 1000,
    };
    // The close (with its code) is queued before the local end hears of the end, so the writer
    // sends this code, not the plain one it would send for the local end going away.
    if code != 1006 {
        let _ = said.send(Said::Close(code)).await;
    }
    let _ = to.shutdown().await;
    drop(to);
}

/// The local end's bytes, out, as binary frames; the reader's pongs and closes in between.
async fn writer<W, R>(mut to: W, mut from: R, side: Side, mut said: mpsc::Receiver<Said>, closing: watch::Sender<bool>)
where
    W: AsyncWrite + Unpin,
    R: AsyncRead + Unpin,
{
    let mut buf = vec![0u8; READ_BUF];
    let mut local_open = true;
    loop {
        tokio::select! {
            // The reader's word first: a close it queued beats the local end's going away.
            biased;
            s = said.recv() => match s {
                Some(Said::Pong(payload)) => {
                    let Ok(frame) = encode(side, OP_PONG, &payload) else { break };
                    if to.write_all(&frame).await.is_err() {
                        break;
                    }
                }
                Some(Said::Close(code)) => {
                    if local_open {
                        if let Ok(frame) = encode(side, OP_CLOSE, &code.to_be_bytes()) {
                            let _ = to.write_all(&frame).await;
                        }
                    }
                    break;
                }
                None => break,
            },
            n = from.read(&mut buf), if local_open => match n {
                Ok(n) if n > 0 => {
                    let Ok(frame) = encode(side, OP_BINARY, &buf[..n]) else { break };
                    if to.write_all(&frame).await.is_err() {
                        break;
                    }
                }
                // The local end is done: say so, and wait for the other side's close.
                _ => {
                    local_open = false;
                    if let Ok(frame) = encode(side, OP_CLOSE, &1000u16.to_be_bytes()) {
                        let _ = to.write_all(&frame).await;
                    }
                    let _ = to.flush().await;
                    closing.send_replace(true);
                }
            },
        }
    }
    let _ = to.flush().await;
    let _ = to.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    const HOST: &str = "relay.example.test";

    fn request(extra: &str) -> String {
        format!("GET /v1/join HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {PROTOCOL}\r\n{extra}\r\n")
    }

    /// Sends `text` raw to a relay's side and returns its answer and the outcome.
    async fn raw_upgrade(text: Vec<u8>) -> (String, Result<String, Refused>) {
        let (mut client, server) = duplex(1 << 20);
        let accepted = tokio::spawn(async move { accept(server, Some(HOST), &[PATH_JOIN, PATH_TUNNEL]).await.map(|(p, _)| p) });
        let _ = client.write_all(&text).await;
        // Nothing more from this client: a head cut short ends there.
        let _ = client.shutdown().await;
        let mut answer = vec![0u8; 4096];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), client.read(&mut answer)).await.unwrap().unwrap_or(0);
        let outcome = accepted.await.unwrap();
        (String::from_utf8_lossy(&answer[..n]).into_owned(), outcome)
    }

    #[test]
    fn the_rfc_example_accept_value() {
        assert_eq!(accept_value("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[tokio::test]
    async fn a_proper_upgrade_is_taken_and_names_no_extension() {
        let (answer, outcome) = raw_upgrade(request("Sec-WebSocket-Extensions: permessage-deflate\r\n").into_bytes()).await;
        assert_eq!(outcome, Ok(PATH_JOIN.to_string()));
        assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");
        assert!(answer.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert!(answer.contains(&format!("Sec-WebSocket-Protocol: {PROTOCOL}")));
        assert!(!answer.to_ascii_lowercase().contains("extensions"), "no compression: {answer}");
    }

    #[tokio::test]
    async fn malformed_upgrades_are_refused_with_a_status() {
        let ok = request("");
        let cases: Vec<(String, Refused, &str)> = vec![
            (ok.replace("GET ", "POST "), Refused::Malformed, "400"),
            (ok.replace("HTTP/1.1", "HTTP/1.0"), Refused::Malformed, "400"),
            (ok.replace("/v1/join", "/v1/other"), Refused::NotFound, "404"),
            (ok.replace(HOST, "other.example.test"), Refused::Forbidden, "403"),
            (request("Origin: https://evil.example\r\n"), Refused::Forbidden, "403"),
            (ok.replace("Upgrade: websocket\r\n", ""), Refused::Malformed, "400"),
            (ok.replace("keep-alive, Upgrade", "keep-alive"), Refused::Malformed, "400"),
            (ok.replace("Version: 13", "Version: 8"), Refused::Version, "426"),
            (ok.replace("dGhlIHNhbXBsZSBub25jZQ==", "c2hvcnQ="), Refused::Malformed, "400"),
            (ok.replace("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n", ""), Refused::Malformed, "400"),
            (ok.replace(&format!("Sec-WebSocket-Protocol: {PROTOCOL}\r\n"), ""), Refused::Malformed, "400"),
            (request("Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"), Refused::Malformed, "400"),
            ("GARBAGE\r\n\r\n".to_string(), Refused::Malformed, "400"),
            (format!("GET /v1/join HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(HEAD_MAX)), Refused::TooLarge, "431"),
            ("A".repeat(HEAD_MAX * 2), Refused::TooLarge, "431"),
        ];
        for (text, why, status) in cases {
            let (answer, outcome) = raw_upgrade(text.clone().into_bytes()).await;
            assert_eq!(outcome, Err(why), "{text:.120}");
            assert!(answer.starts_with(&format!("HTTP/1.1 {status}")), "{answer} for {text:.80}");
        }
        // Too many headers.
        let many: String = (0..HEADERS_MAX + 1).map(|i| format!("X-{i}: y\r\n")).collect();
        assert_eq!(raw_upgrade(request(&many).into_bytes()).await.1, Err(Refused::Malformed));
        // Ended before the head did: no answer.
        let (answer, outcome) = raw_upgrade(b"GET /v1/join HTTP/1.1\r\n".to_vec()).await;
        assert_eq!(outcome, Err(Refused::Ended));
        assert!(answer.is_empty());
    }

    async fn pair() -> (DuplexStream, DuplexStream) {
        let (c, s) = duplex(1 << 20);
        let server = tokio::spawn(async move { accept(s, Some(HOST), &[PATH_JOIN]).await.unwrap().1 });
        let client = connect(c, HOST, PATH_JOIN).await.unwrap();
        (client, server.await.unwrap())
    }

    #[tokio::test]
    async fn bytes_go_both_ways_and_an_end_ends_the_other() {
        let (mut client, mut server) = pair().await;
        let big: Vec<u8> = (0..300_000u32).map(|i| (i * 7) as u8).collect();
        let b2 = big.clone();
        let sent = tokio::spawn(async move {
            client.write_all(&b2).await.unwrap();
            client.write_all(b"end").await.unwrap();
            client
        });
        let mut got = vec![0u8; big.len() + 3];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got[..big.len()], &big[..]);
        let mut client = sent.await.unwrap();
        server.write_all(b"back").await.unwrap();
        let mut back = [0u8; 4];
        client.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"back");
        drop(client);
        let mut rest = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(2), server.read_to_end(&mut rest)).await.unwrap().unwrap();
        assert!(rest.is_empty());
    }

    /// A relay's side after a proper upgrade, with the client's raw frames sent as given: what the
    /// local end reads, and the raw frames the relay sent back.
    async fn server_reads(frames: Vec<Vec<u8>>) -> (Vec<u8>, Vec<u8>) {
        let (mut c, s) = duplex(1 << 20);
        let server = tokio::spawn(async move { accept(s, Some(HOST), &[PATH_JOIN]).await.unwrap().1 });
        c.write_all(request("").as_bytes()).await.unwrap();
        let (_, rest) = read_head(&mut c).await.unwrap();
        assert!(rest.is_empty());
        let mut local = server.await.unwrap();
        for f in frames {
            let _ = c.write_all(&f).await;
        }
        let mut got = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), local.read_to_end(&mut got)).await;
        drop(local);
        let mut back = Vec::new();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), c.read_to_end(&mut back)).await;
        (got, back)
    }

    fn masked(opcode_byte: u8, payload: &[u8]) -> Vec<u8> {
        let mut f = encode(Side::Client, OP_BINARY, payload).unwrap();
        f[0] = opcode_byte;
        f
    }

    fn close_code(back: &[u8]) -> Option<u16> {
        let at = back.windows(2).rposition(|w| w[0] == 0x88 && w[1] == 0x02)?;
        Some(u16::from_be_bytes([back[at + 2], back[at + 3]]))
    }

    #[tokio::test]
    async fn fragments_arrive_as_one_stream_and_pings_are_answered() {
        let close = encode(Side::Client, OP_CLOSE, &1000u16.to_be_bytes()).unwrap();
        let (got, back) = server_reads(vec![
            masked(OP_BINARY, b"one "),             // FIN not set: a message begins
            encode(Side::Client, OP_PING, b"p").unwrap(), // a control frame between fragments
            masked(OP_CONTINUATION, b"two "),
            masked(0x80 | OP_CONTINUATION, b"three"),
            encode(Side::Client, OP_BINARY, b" four").unwrap(),
            close,
        ])
        .await;
        assert_eq!(got, b"one two three four");
        assert!(back.windows(3).any(|w| w == [0x8A, 0x01, b'p']), "the pong: {back:?}");
        assert_eq!(close_code(&back), Some(1000));
    }

    #[tokio::test]
    async fn frames_against_the_rules_close_the_pipe() {
        let unmasked = {
            let mut f = vec![0x82, 0x03];
            f.extend_from_slice(b"abc");
            f
        };
        let mut oversized = vec![0x82, 0xFF];
        oversized.extend_from_slice(&(FRAME_MAX as u64 + 1).to_be_bytes());
        oversized.extend_from_slice(&[0, 0, 0, 0]);
        let mut huge = vec![0x82, 0xFF];
        huge.extend_from_slice(&u64::MAX.to_be_bytes());
        let mut long_ping = encode(Side::Client, OP_PING, &[0u8; 126]).unwrap();
        long_ping[0] = 0x89;
        let cases: Vec<(&str, Vec<Vec<u8>>, u16)> = vec![
            ("unmasked from a client", vec![unmasked], 1002),
            ("text", vec![encode(Side::Client, OP_TEXT, b"hi").unwrap()], 1003),
            ("a reserved opcode", vec![masked(0x83, b"x")], 1002),
            ("a reserved bit", vec![masked(0xC2, b"x")], 1002),
            ("over the frame limit", vec![oversized], 1009),
            ("a length past any limit", vec![huge], 1009),
            ("a fragmented ping", vec![masked(OP_PING, b"x")], 1002),
            ("a ping over 125 bytes", vec![long_ping], 1002),
            ("a continuation with no message", vec![masked(0x80 | OP_CONTINUATION, b"x")], 1002),
            ("a new message inside one", vec![masked(OP_BINARY, b"a"), masked(0x82, b"b")], 1002),
        ];
        for (what, frames, code) in cases {
            let (got, back) = server_reads(frames).await;
            assert!(got.len() <= 1, "{what}: {got:?}");
            assert_eq!(close_code(&back), Some(code), "{what}: {back:?}");
        }
    }

    #[tokio::test]
    async fn a_client_takes_only_a_proper_answer() {
        async fn answered(answer: String) -> io::Result<DuplexStream> {
            let (c, mut s) = duplex(1 << 16);
            let server = tokio::spawn(async move {
                let (head, _) = read_head(&mut s).await.unwrap();
                let text = String::from_utf8(head).unwrap();
                let key = text.lines().find_map(|l| l.strip_prefix("Sec-WebSocket-Key: ")).unwrap().to_string();
                s.write_all(answer.replace("{accept}", &accept_value(&key)).as_bytes()).await.unwrap();
                s
            });
            let out = connect(c, HOST, PATH_JOIN).await;
            let _ = server.await;
            out
        }
        let good = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {{accept}}\r\nSec-WebSocket-Protocol: {PROTOCOL}\r\n\r\n");
        assert!(answered(good.clone()).await.is_ok());
        assert!(answered(good.replace("101 Switching Protocols", "200 OK")).await.is_err());
        assert!(answered(good.replace("{accept}", "AAAAAAAAAAAAAAAAAAAAAAAAAAA=")).await.is_err());
        assert!(answered(good.replace(PROTOCOL, "other")).await.is_err());
        assert!(answered(good.replace("\r\n\r\n", "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n")).await.is_err());
        assert!(answered("HTTP/1.1 101 OK\r\n".to_string() + &"X: y\r\n".repeat(2000)).await.is_err());
    }

    #[tokio::test]
    async fn a_client_closes_on_a_masked_frame_from_the_server() {
        let (c, mut s) = duplex(1 << 16);
        let server = tokio::spawn(async move {
            let (head, _) = read_head(&mut s).await.unwrap();
            let text = String::from_utf8(head).unwrap();
            let key = text.lines().find_map(|l| l.strip_prefix("Sec-WebSocket-Key: ")).unwrap().to_string();
            let answer = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: {PROTOCOL}\r\n\r\n", accept_value(&key));
            s.write_all(answer.as_bytes()).await.unwrap();
            // Masked, as only a client may send.
            s.write_all(&encode(Side::Client, OP_BINARY, b"secret").unwrap()).await.unwrap();
            let mut back = Vec::new();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), s.read_to_end(&mut back)).await;
            back
        });
        let mut local = connect(c, HOST, PATH_JOIN).await.unwrap();
        let mut got = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(2), local.read_to_end(&mut got)).await.unwrap().unwrap();
        assert!(got.is_empty());
        drop(local);
        let back = server.await.unwrap();
        // The client's close, masked: 0x88, then 0x82 (mask bit, length 2).
        assert!(back.windows(2).any(|w| w == [0x88, 0x82]), "{back:?}");
    }
}

//! The relay's two Noise channels, and the messages under them.
//!
//! - **Host tunnel**: `Noise_IK_25519_ChaChaPoly_SHA256`. The host knows the relay's static key from
//!   its own setting and proves its own static key; the relay learns which host it is. Both handshake
//!   payloads are empty: nothing is acted on before the handshake is complete, so a replayed msg1
//!   changes nothing (the replayer cannot read msg2 nor send a transport message).
//! - **Share join**: `Noise_NK_25519_ChaChaPoly_SHA256`. The guest knows the relay's key; the relay
//!   learns nothing of the guest but the label and the app it asks for (msg1's payload, encrypted to
//!   the relay). Inside this channel go the share link's own Noise IK bytes, which the relay cannot
//!   read.
//!
//! On the wire every Noise message is `[length u16 BE][message]`.

use std::io;
use std::sync::Arc;

use snow::{Builder, HandshakeState, StatelessTransportState};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};

/// What a host tunnel starts with, before its msg1.
pub const PREAMBLE_HOST: &[u8; 8] = b"ARIRLY1H";
/// What a share join starts with, before its msg1.
pub const PREAMBLE_JOIN: &[u8; 8] = b"ARIRLY1J";

const TUNNEL: &str = "Noise_IK_25519_ChaChaPoly_SHA256";
const JOIN: &str = "Noise_NK_25519_ChaChaPoly_SHA256";
const TUNNEL_PROLOGUE: &[u8] = b"ari-relay tunnel v1";
const JOIN_PROLOGUE: &[u8] = b"ari-relay join v1";

pub const KEY_LEN: usize = 32;
/// A Noise message's largest size.
pub const MESSAGE_MAX: usize = 65535;
const TAG: usize = 16;
/// The largest plaintext of one transport message.
pub const PLAIN_MAX: usize = MESSAGE_MAX - TAG;
/// The plaintext chunk a [`duplex`] channel cuts a byte stream into.
pub const CHUNK: usize = 16 * 1024;

/// What a share join's msg2 answers.
pub mod join_status {
    /// The host is there: the bytes that follow are its.
    pub const OK: u8 = 0;
    /// No host under that label is connected now (or the label is unknown — the relay does not say which).
    pub const NO_HOST: u8 = 1;
    /// Over a limit.
    pub const LIMIT: u8 = 2;
    /// The host's guests used up this month's transfer on the relay: no new guest until it resets.
    pub const QUOTA: u8 = 3;
}

/// A static key pair.
#[derive(Clone)]
pub struct Keypair {
    pub private: [u8; KEY_LEN],
    pub public: [u8; KEY_LEN],
}

impl std::fmt::Debug for Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keypair").field("public", &self.public).finish_non_exhaustive()
    }
}

impl Keypair {
    pub fn generate() -> Keypair {
        let pair = Builder::new(TUNNEL.parse().expect("a supported pattern")).generate_keypair().expect("the system's randomness");
        let mut out = Keypair { private: [0; KEY_LEN], public: [0; KEY_LEN] };
        out.private.copy_from_slice(&pair.private);
        out.public.copy_from_slice(&pair.public);
        out
    }
}

fn bad(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

async fn read_message<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await?;
    let len = u16::from_be_bytes(len) as usize;
    if len == 0 {
        return Err(bad("an empty message"));
    }
    let mut out = vec![0u8; len];
    r.read_exact(&mut out).await?;
    Ok(out)
}

async fn write_message<W: AsyncWrite + Unpin>(w: &mut W, message: &[u8]) -> io::Result<()> {
    let len = u16::try_from(message.len()).map_err(|_| bad("a message over 64 KiB"))?;
    let mut out = Vec::with_capacity(2 + message.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(message);
    w.write_all(&out).await?;
    w.flush().await
}

/// The sending half of a channel after its handshake.
pub struct ChannelWriter<W> {
    w: W,
    state: Arc<StatelessTransportState>,
    nonce: u64,
}

/// The receiving half of a channel after its handshake.
pub struct ChannelReader<R> {
    r: R,
    state: Arc<StatelessTransportState>,
    nonce: u64,
}

impl<W: AsyncWrite + Unpin> ChannelWriter<W> {
    /// Sends `plain` (at most [`PLAIN_MAX`] bytes) as one message.
    pub async fn send(&mut self, plain: &[u8]) -> io::Result<()> {
        if plain.len() > PLAIN_MAX {
            return Err(bad("a message over the limit"));
        }
        let mut out = vec![0u8; plain.len() + TAG];
        let n = self.state.write_message(self.nonce, plain, &mut out).map_err(|_| bad("could not encrypt"))?;
        self.nonce = self.nonce.checked_add(1).ok_or_else(|| bad("the channel's nonces are spent"))?;
        write_message(&mut self.w, &out[..n]).await
    }

    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.w.shutdown().await
    }
}

impl<R: AsyncRead + Unpin> ChannelReader<R> {
    /// The next message's plaintext. An altered, reordered or forged message is an error, and the
    /// channel is not to be used after one.
    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        let message = read_message(&mut self.r).await?;
        if message.len() < TAG {
            return Err(bad("a message shorter than its tag"));
        }
        let mut out = vec![0u8; message.len()];
        let n = self.state.read_message(self.nonce, &message, &mut out).map_err(|_| bad("a message that does not decrypt"))?;
        self.nonce = self.nonce.checked_add(1).ok_or_else(|| bad("the channel's nonces are spent"))?;
        out.truncate(n);
        Ok(out)
    }
}

pub type Halves<S> = (ChannelReader<ReadHalf<S>>, ChannelWriter<WriteHalf<S>>);

fn halves<S: AsyncRead + AsyncWrite>(stream: S, state: HandshakeState) -> io::Result<Halves<S>> {
    let state = Arc::new(state.into_stateless_transport_mode().map_err(|_| bad("the handshake did not finish"))?);
    let (r, w) = tokio::io::split(stream);
    Ok((ChannelReader { r, state: Arc::clone(&state), nonce: 0 }, ChannelWriter { w, state, nonce: 0 }))
}

/// The host's side of a tunnel: the preamble, msg1 to the relay whose key is `relay`, msg2 back.
/// Fails when the answer is not from that key.
pub async fn host_connect<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, me: &Keypair, relay: &[u8; KEY_LEN]) -> io::Result<Halves<S>> {
    let mut state = Builder::new(TUNNEL.parse().expect("a supported pattern"))
        .local_private_key(&me.private)
        .and_then(|b| b.remote_public_key(relay))
        .and_then(|b| b.prologue(TUNNEL_PROLOGUE))
        .and_then(|b| b.build_initiator())
        .map_err(|_| bad("a key the handshake does not take"))?;
    let mut msg1 = vec![0u8; 256];
    let n = state.write_message(&[], &mut msg1).map_err(|_| bad("could not start the handshake"))?;
    stream.write_all(PREAMBLE_HOST).await?;
    write_message(&mut stream, &msg1[..n]).await?;
    let msg2 = read_message(&mut stream).await?;
    let mut payload = vec![0u8; msg2.len()];
    state.read_message(&msg2, &mut payload).map_err(|_| bad("the relay's answer is not from its key"))?;
    halves(stream, state)
}

/// The relay's side of a tunnel, after the preamble: msg1, msg2. The host's static key, and the
/// channel. The host is proven only once a transport message from it decrypts.
pub async fn relay_accept_host<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, relay: &Keypair) -> io::Result<([u8; KEY_LEN], Halves<S>)> {
    let mut state = Builder::new(TUNNEL.parse().expect("a supported pattern"))
        .local_private_key(&relay.private)
        .and_then(|b| b.prologue(TUNNEL_PROLOGUE))
        .and_then(|b| b.build_responder())
        .map_err(|_| bad("the relay's key"))?;
    let msg1 = read_message(&mut stream).await?;
    if msg1.len() > 256 {
        return Err(bad("a msg1 too large"));
    }
    let mut payload = vec![0u8; msg1.len()];
    state.read_message(&msg1, &mut payload).map_err(|_| bad("a msg1 that does not decrypt"))?;
    let host: [u8; KEY_LEN] = state.get_remote_static().and_then(|k| k.try_into().ok()).ok_or_else(|| bad("no host key"))?;
    let mut msg2 = vec![0u8; 256];
    let n = state.write_message(&[], &mut msg2).map_err(|_| bad("could not answer"))?;
    write_message(&mut stream, &msg2[..n]).await?;
    Ok((host, halves(stream, state)?))
}

fn join_payload(label: &str, app_ref: &[u8; 16]) -> Vec<u8> {
    let mut out = vec![label.len().min(crate::frame::LABEL_MAX) as u8];
    out.extend_from_slice(&label.as_bytes()[..label.len().min(crate::frame::LABEL_MAX)]);
    out.extend_from_slice(app_ref);
    out
}

/// A guest's join: the preamble, msg1 (the label and the app, to the relay whose key is `relay`),
/// msg2 with the relay's answer. The answer is one of [`join_status`]; only `OK` is followed by the
/// host's bytes.
pub async fn guest_join<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, relay: &[u8; KEY_LEN], label: &str, app_ref: &[u8; 16]) -> io::Result<(u8, Halves<S>)> {
    let mut state = Builder::new(JOIN.parse().expect("a supported pattern"))
        .remote_public_key(relay)
        .and_then(|b| b.prologue(JOIN_PROLOGUE))
        .and_then(|b| b.build_initiator())
        .map_err(|_| bad("a key the handshake does not take"))?;
    let payload = join_payload(label, app_ref);
    let mut msg1 = vec![0u8; 256];
    let n = state.write_message(&payload, &mut msg1).map_err(|_| bad("could not start the handshake"))?;
    stream.write_all(PREAMBLE_JOIN).await?;
    write_message(&mut stream, &msg1[..n]).await?;
    let msg2 = read_message(&mut stream).await?;
    let mut answer = vec![0u8; msg2.len()];
    let n = state.read_message(&msg2, &mut answer).map_err(|_| bad("the relay's answer is not from its key"))?;
    if n != 1 {
        return Err(bad("an answer of another size"));
    }
    Ok((answer[0], halves(stream, state)?))
}

/// A join the relay read and has not answered yet.
pub struct JoinRequest<S> {
    pub label: String,
    pub app_ref: [u8; 16],
    state: HandshakeState,
    stream: S,
}

/// The relay's side of a join, after the preamble: msg1 and what it asks for. Refused when the
/// label is not one.
pub async fn relay_read_join<S: AsyncRead + AsyncWrite + Unpin>(mut stream: S, relay: &Keypair) -> io::Result<JoinRequest<S>> {
    let mut state = Builder::new(JOIN.parse().expect("a supported pattern"))
        .local_private_key(&relay.private)
        .and_then(|b| b.prologue(JOIN_PROLOGUE))
        .and_then(|b| b.build_responder())
        .map_err(|_| bad("the relay's key"))?;
    let msg1 = read_message(&mut stream).await?;
    if msg1.len() > 256 {
        return Err(bad("a msg1 too large"));
    }
    let mut payload = vec![0u8; msg1.len()];
    let n = state.read_message(&msg1, &mut payload).map_err(|_| bad("a msg1 that does not decrypt"))?;
    let payload = &payload[..n];
    let (&len, rest) = payload.split_first().ok_or_else(|| bad("no label"))?;
    let len = len as usize;
    if rest.len() != len + 16 {
        return Err(bad("a join of another size"));
    }
    let label = std::str::from_utf8(&rest[..len]).ok().filter(|l| crate::frame::valid_label(l)).ok_or_else(|| bad("not a label"))?.to_string();
    let app_ref: [u8; 16] = rest[len..].try_into().map_err(|_| bad("no app"))?;
    Ok(JoinRequest { label, app_ref, state, stream })
}

impl<S: AsyncRead + AsyncWrite + Unpin> JoinRequest<S> {
    /// msg2 with `status`. The channel, for `join_status::OK`; after any other answer the caller
    /// drops it.
    pub async fn answer(mut self, status: u8) -> io::Result<Halves<S>> {
        let mut msg2 = vec![0u8; 256];
        let n = self.state.write_message(&[status], &mut msg2).map_err(|_| bad("could not answer"))?;
        write_message(&mut self.stream, &msg2[..n]).await?;
        halves(self.stream, self.state)
    }
}

/// A byte stream carried by a channel: what is written to the returned end goes out in messages of
/// at most [`CHUNK`] bytes, and what comes in is read from it. An error on the channel ends the
/// stream (the reader sees an end, or an error on its next write).
///
/// Dropping the returned end ends the sending side at once (the other side sees the channel end);
/// the receiving task ends when the other side closes or sends again. So it is for a peer that
/// answers an end with its own — the deck's share link over the relay, whose `Pipe` has its own
/// keep-alive. Code that faces an untrusted peer pumps the halves itself under its own timer.
pub fn duplex<R, W>(mut reader: ChannelReader<R>, mut writer: ChannelWriter<W>) -> DuplexStream
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (ours, theirs) = tokio::io::duplex(4 * CHUNK);
    let (mut from, mut to) = tokio::io::split(ours);
    tokio::spawn(async move {
        let mut buf = vec![0u8; CHUNK];
        loop {
            match from.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if writer.send(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = writer.shutdown().await;
    });
    tokio::spawn(async move {
        while let Ok(plain) = reader.recv().await {
            if plain.is_empty() {
                continue;
            }
            if to.write_all(&plain).await.is_err() {
                break;
            }
        }
        let _ = to.shutdown().await;
    });
    theirs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_tunnel_handshake_names_the_host_and_carries_messages_both_ways() {
        let (relay, host) = (Keypair::generate(), Keypair::generate());
        let (a, b) = tokio::io::duplex(1 << 16);
        let relay_side = {
            let relay = relay.clone();
            tokio::spawn(async move {
                let mut b = b;
                let mut pre = [0u8; 8];
                b.read_exact(&mut pre).await.unwrap();
                assert_eq!(&pre, PREAMBLE_HOST);
                relay_accept_host(b, &relay).await.unwrap()
            })
        };
        let (mut hr, mut hw) = host_connect(a, &host, &relay.public).await.unwrap();
        let (key, (mut rr, mut rw)) = relay_side.await.unwrap();
        assert_eq!(key, host.public);
        hw.send(b"hello").await.unwrap();
        assert_eq!(rr.recv().await.unwrap(), b"hello");
        rw.send(b"back").await.unwrap();
        assert_eq!(hr.recv().await.unwrap(), b"back");
    }

    #[tokio::test]
    async fn a_host_that_pins_another_relay_key_does_not_connect() {
        let (relay, other, host) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let (a, b) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let mut b = b;
            let mut pre = [0u8; 8];
            b.read_exact(&mut pre).await.unwrap();
            let _ = relay_accept_host(b, &relay).await;
        });
        assert!(host_connect(a, &host, &other.public).await.is_err());
    }

    #[tokio::test]
    async fn an_altered_message_is_refused() {
        let (relay, host) = (Keypair::generate(), Keypair::generate());
        let (a, b) = tokio::io::duplex(1 << 16);
        let relay2 = relay.clone();
        let relay_side = tokio::spawn(async move {
            let mut b = b;
            let mut pre = [0u8; 8];
            b.read_exact(&mut pre).await.unwrap();
            relay_accept_host(b, &relay2).await.unwrap()
        });
        let (_hr, hw) = host_connect(a, &host, &relay.public).await.unwrap();
        let (_, (mut rr, _rw)) = relay_side.await.unwrap();
        // Encrypt a message by hand and flip one byte of it on the way.
        let mut out = vec![0u8; 5 + TAG];
        let n = hw.state.write_message(0, b"hello", &mut out).unwrap();
        out[3] ^= 1;
        let mut w = hw.w;
        write_message(&mut w, &out[..n]).await.unwrap();
        assert!(rr.recv().await.is_err());
    }

    #[tokio::test]
    async fn a_join_carries_its_label_and_app_and_then_bytes() {
        let relay = Keypair::generate();
        let (a, b) = tokio::io::duplex(1 << 16);
        let relay2 = relay.clone();
        let relay_side = tokio::spawn(async move {
            let mut b = b;
            let mut pre = [0u8; 8];
            b.read_exact(&mut pre).await.unwrap();
            assert_eq!(&pre, PREAMBLE_JOIN);
            let req = relay_read_join(b, &relay2).await.unwrap();
            assert_eq!(req.label, "office");
            assert_eq!(req.app_ref, [5; 16]);
            req.answer(join_status::OK).await.unwrap()
        });
        let (status, (gr, gw)) = guest_join(a, &relay.public, "office", &[5; 16]).await.unwrap();
        assert_eq!(status, join_status::OK);
        let (rr, rw) = relay_side.await.unwrap();
        let mut guest = duplex(gr, gw);
        let mut relay_end = duplex(rr, rw);
        let big = vec![7u8; 100_000];
        guest.write_all(&big).await.unwrap();
        let mut got = vec![0u8; big.len()];
        relay_end.read_exact(&mut got).await.unwrap();
        assert_eq!(got, big);
    }

    #[tokio::test]
    async fn a_join_to_another_relay_key_fails() {
        let (relay, other) = (Keypair::generate(), Keypair::generate());
        let (a, b) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            let mut b = b;
            let mut pre = [0u8; 8];
            b.read_exact(&mut pre).await.unwrap();
            if let Ok(req) = relay_read_join(b, &relay).await {
                let _ = req.answer(join_status::OK).await;
            }
        });
        assert!(guest_join(a, &other.public, "office", &[5; 16]).await.is_err());
    }
}

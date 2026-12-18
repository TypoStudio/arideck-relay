//! One frame of a host tunnel: `[kind u8][stream u32 BE][body]`, the plaintext of
//! one Noise transport message. Decoding takes untrusted bytes: it is bounded, strict about lengths,
//! and never panics.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The most a `DATA` frame carries.
pub const DATA_MAX: usize = 16 * 1024;
/// Labels a tunnel registers at most.
pub const LABELS_MAX: usize = 32;
/// A label: `[a-z0-9-]`, 1–40 characters, no `-` at either end.
pub const LABEL_MAX: usize = 40;
/// A registration code: at most this many bytes.
pub const CODE_MAX: usize = 64;

const REGISTER: u8 = 1;
const REGISTERED: u8 = 2;
const OPEN: u8 = 3;
const DATA: u8 = 4;
const WINDOW: u8 = 5;
const FIN: u8 = 6;
const RESET: u8 = 7;
const PING: u8 = 8;
const PONG: u8 = 9;
const GOAWAY: u8 = 10;
const CHECK: u8 = 11;
const USAGE_ASK: u8 = 12;
const USAGE: u8 = 13;

/// Which entrance a guest came by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entrance {
    /// A browser's TLS connection to `<label>.<suffix>`; its bytes start with the ClientHello.
    Web,
    /// An Ari Deck guest of a shared app; its bytes are the share link's Noise IK.
    Share,
}

/// What the relay says about one label of a `REGISTER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Registered to this tunnel.
    Ok,
    /// No code and no trust for this key: the relay gives no name without the operator's leave.
    NotAllowed,
    /// The label belongs to another host's key.
    Taken,
    /// The code does not match.
    BadCode,
    /// Over a limit (labels per tunnel, tunnels).
    Limit,
    /// Not a label.
    Malformed,
    /// A `CHECK`'s answer only: nobody holds the label, and this key may take it.
    Free,
    /// This key holds as many names as the relay lets one key hold.
    TooMany,
}

impl Outcome {
    fn byte(self) -> u8 {
        match self {
            Outcome::Ok => 0,
            Outcome::NotAllowed => 1,
            Outcome::Taken => 2,
            Outcome::BadCode => 3,
            Outcome::Limit => 4,
            Outcome::Malformed => 5,
            Outcome::Free => 6,
            Outcome::TooMany => 7,
        }
    }

    fn of(b: u8) -> Option<Outcome> {
        Some(match b {
            0 => Outcome::Ok,
            1 => Outcome::NotAllowed,
            2 => Outcome::Taken,
            3 => Outcome::BadCode,
            4 => Outcome::Limit,
            5 => Outcome::Malformed,
            6 => Outcome::Free,
            7 => Outcome::TooMany,
            _ => return None,
        })
    }

    /// A short code for logs and the deck's refusals.
    pub fn code(self) -> &'static str {
        match self {
            Outcome::Ok => "ok",
            Outcome::NotAllowed => "relay_not_allowed",
            Outcome::Taken => "relay_name_taken",
            Outcome::BadCode => "relay_bad_code",
            Outcome::Limit => "relay_limit",
            Outcome::Malformed => "relay_bad_name",
            Outcome::Free => "relay_name_free",
            Outcome::TooMany => "relay_too_many_names",
        }
    }
}

/// A host key's transfer this month (UTC), as the relay counts it: bytes both ways over all its names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub used: u64,
    /// The monthly cap; 0 is none.
    pub cap: u64,
    /// When the month ends and the count starts again (seconds since the epoch).
    pub resets_at: u64,
}

/// A stream the relay opens toward the host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Open {
    pub entrance: Entrance,
    pub label: String,
    /// The guest's address as the relay saw it.
    pub peer: SocketAddr,
    /// The shared app the guest asks for (`Entrance::Share` only).
    pub app_ref: Option<[u8; 16]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// Host → relay, once, right after the handshake: labels and their codes (empty when none).
    Register(Vec<(String, Vec<u8>)>),
    /// Relay → host: what became of each label (of a `REGISTER`), or what would (of a `CHECK`).
    Registered(Vec<(String, Outcome)>),
    /// Host → relay, once, right after the handshake, instead of a `REGISTER`: may this key use these
    /// labels? Nothing is bound and no code is spent; the relay answers `REGISTERED` — `Ok` (this
    /// key's already), `Free`, `Taken`, `NotAllowed` (free, but this key needs the operator's code),
    /// `Malformed` — and closes. Advice only: the `REGISTER` decides.
    Check(Vec<String>),
    /// Host → relay, once, right after the handshake, instead of a `REGISTER`: how much has this key's
    /// guests moved this month, against what cap? The relay answers `USAGE` and closes.
    UsageAsk,
    /// Relay → host, the answer to `USAGE_ASK`.
    Usage(Usage),
    Open(u32, Open),
    Data(u32, Vec<u8>),
    Window(u32, u32),
    Fin(u32),
    Reset(u32, u8),
    Ping(u64),
    Pong(u64),
    GoAway(u8),
}

/// Why a tunnel is told to go (`GOAWAY`).
pub mod goaway {
    /// A newer tunnel of the same host key took this tunnel's labels.
    pub const REPLACED: u8 = 1;
    /// The relay is stopping.
    pub const SHUTDOWN: u8 = 2;
    /// The host broke the protocol (a second `REGISTER`, a frame the relay does not take).
    pub const PROTOCOL: u8 = 3;
}

/// Why a stream was reset.
pub mod reset {
    /// The host has nothing for that label or app.
    pub const NO_ROUTE: u8 = 1;
    /// Over a limit.
    pub const LIMIT: u8 = 2;
    /// The other end went away.
    pub const GONE: u8 = 3;
    /// Idle for too long.
    pub const IDLE: u8 = 4;
}

/// Whether `label` is one: `[a-z0-9-]{1,40}`, not starting or ending with `-`.
pub fn valid_label(label: &str) -> bool {
    let b = label.as_bytes();
    !b.is_empty()
        && b.len() <= LABEL_MAX
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[0] != b'-'
        && b[b.len() - 1] != b'-'
}

fn put_label(out: &mut Vec<u8>, label: &str) {
    out.push(label.len() as u8);
    out.extend_from_slice(label.as_bytes());
}

fn put_addr(out: &mut Vec<u8>, addr: &SocketAddr) {
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

impl Frame {
    /// The stream a frame is about (0 for the tunnel's own).
    pub fn stream(&self) -> u32 {
        match self {
            Frame::Open(s, _) | Frame::Data(s, _) | Frame::Window(s, _) | Frame::Fin(s) | Frame::Reset(s, _) => *s,
            _ => 0,
        }
    }

    /// The bytes of this frame. Labels and codes over their limits are the caller's mistake: they
    /// are cut to fit, so the frame still decodes (and the other side refuses the label).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        let (kind, stream) = match self {
            Frame::Register(_) => (REGISTER, 0),
            Frame::Registered(_) => (REGISTERED, 0),
            Frame::Check(_) => (CHECK, 0),
            Frame::UsageAsk => (USAGE_ASK, 0),
            Frame::Usage(_) => (USAGE, 0),
            Frame::Open(s, _) => (OPEN, *s),
            Frame::Data(s, _) => (DATA, *s),
            Frame::Window(s, _) => (WINDOW, *s),
            Frame::Fin(s) => (FIN, *s),
            Frame::Reset(s, _) => (RESET, *s),
            Frame::Ping(_) => (PING, 0),
            Frame::Pong(_) => (PONG, 0),
            Frame::GoAway(_) => (GOAWAY, 0),
        };
        out.push(kind);
        out.extend_from_slice(&stream.to_be_bytes());
        match self {
            Frame::Register(labels) => {
                let labels = &labels[..labels.len().min(LABELS_MAX)];
                out.push(labels.len() as u8);
                for (label, code) in labels {
                    put_label(&mut out, &label[..label.len().min(LABEL_MAX)]);
                    let code = &code[..code.len().min(CODE_MAX)];
                    out.push(code.len() as u8);
                    out.extend_from_slice(code);
                }
            }
            Frame::Registered(labels) => {
                let labels = &labels[..labels.len().min(LABELS_MAX)];
                out.push(labels.len() as u8);
                for (label, outcome) in labels {
                    put_label(&mut out, &label[..label.len().min(LABEL_MAX)]);
                    out.push(outcome.byte());
                }
            }
            Frame::Check(labels) => {
                let labels = &labels[..labels.len().min(LABELS_MAX)];
                out.push(labels.len() as u8);
                for label in labels {
                    put_label(&mut out, &label[..label.len().min(LABEL_MAX)]);
                }
            }
            Frame::UsageAsk => {}
            Frame::Usage(u) => {
                for n in [u.used, u.cap, u.resets_at] {
                    out.extend_from_slice(&n.to_be_bytes());
                }
            }
            Frame::Open(_, open) => {
                out.push(match open.entrance {
                    Entrance::Web => 1,
                    Entrance::Share => 2,
                });
                put_label(&mut out, &open.label[..open.label.len().min(LABEL_MAX)]);
                put_addr(&mut out, &open.peer);
                if open.entrance == Entrance::Share {
                    out.extend_from_slice(&open.app_ref.unwrap_or([0; 16]));
                }
            }
            Frame::Data(_, bytes) => out.extend_from_slice(&bytes[..bytes.len().min(DATA_MAX)]),
            Frame::Window(_, add) => out.extend_from_slice(&add.to_be_bytes()),
            Frame::Fin(_) => {}
            Frame::Reset(_, why) | Frame::GoAway(why) => out.push(*why),
            Frame::Ping(n) | Frame::Pong(n) => out.extend_from_slice(&n.to_be_bytes()),
        }
        out
    }

    /// One frame from `bytes`, which must hold exactly one. `None` for anything malformed.
    pub fn decode(bytes: &[u8]) -> Option<Frame> {
        let mut r = Reader { bytes, at: 0 };
        let kind = r.u8()?;
        let stream = r.u32()?;
        let frame = match kind {
            REGISTER => {
                let n = r.u8()? as usize;
                if n > LABELS_MAX {
                    return None;
                }
                let mut labels = Vec::with_capacity(n);
                for _ in 0..n {
                    let label = r.label()?;
                    let len = r.u8()? as usize;
                    if len > CODE_MAX {
                        return None;
                    }
                    labels.push((label, r.take(len)?.to_vec()));
                }
                Frame::Register(labels)
            }
            REGISTERED => {
                let n = r.u8()? as usize;
                if n > LABELS_MAX {
                    return None;
                }
                let mut labels = Vec::with_capacity(n);
                for _ in 0..n {
                    let label = r.label()?;
                    labels.push((label, Outcome::of(r.u8()?)?));
                }
                Frame::Registered(labels)
            }
            CHECK => {
                let n = r.u8()? as usize;
                if n > LABELS_MAX {
                    return None;
                }
                let mut labels = Vec::with_capacity(n);
                for _ in 0..n {
                    labels.push(r.label()?);
                }
                Frame::Check(labels)
            }
            USAGE_ASK => Frame::UsageAsk,
            USAGE => Frame::Usage(Usage { used: r.u64()?, cap: r.u64()?, resets_at: r.u64()? }),
            OPEN => {
                let entrance = match r.u8()? {
                    1 => Entrance::Web,
                    2 => Entrance::Share,
                    _ => return None,
                };
                let label = r.label()?;
                let ip = match r.u8()? {
                    4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(r.take(4)?).ok()?)),
                    6 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(r.take(16)?).ok()?)),
                    _ => return None,
                };
                let port = r.u16()?;
                let app_ref = match entrance {
                    Entrance::Share => Some(<[u8; 16]>::try_from(r.take(16)?).ok()?),
                    Entrance::Web => None,
                };
                Frame::Open(stream, Open { entrance, label, peer: SocketAddr::new(ip, port), app_ref })
            }
            DATA => {
                let rest = r.rest();
                if rest.is_empty() || rest.len() > DATA_MAX {
                    return None;
                }
                Frame::Data(stream, rest.to_vec())
            }
            WINDOW => Frame::Window(stream, r.u32()?),
            FIN => Frame::Fin(stream),
            RESET => Frame::Reset(stream, r.u8()?),
            PING => Frame::Ping(r.u64()?),
            PONG => Frame::Pong(r.u64()?),
            GOAWAY => Frame::GoAway(r.u8()?),
            _ => return None,
        };
        // Frames of the tunnel itself carry stream 0; a stream's frames never do.
        let stream_frame = matches!(frame, Frame::Open(..) | Frame::Data(..) | Frame::Window(..) | Frame::Fin(_) | Frame::Reset(..));
        if (stream == 0) == stream_frame || !r.done() {
            return None;
        }
        Some(frame)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let out = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(out)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn label(&mut self) -> Option<String> {
        let len = self.u8()? as usize;
        let label = std::str::from_utf8(self.take(len)?).ok()?;
        valid_label(label).then(|| label.to_string())
    }
    fn rest(&mut self) -> &'a [u8] {
        let out = &self.bytes[self.at.min(self.bytes.len())..];
        self.at = self.bytes.len();
        out
    }
    fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn every() -> Vec<Frame> {
        let peer: SocketAddr = "203.0.113.7:51234".parse().unwrap();
        let peer6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        vec![
            Frame::Register(vec![("crm".into(), b"code".to_vec()), ("office-1".into(), vec![])]),
            Frame::Registered(vec![("crm".into(), Outcome::Ok), ("x".into(), Outcome::Taken), ("y".into(), Outcome::Free)]),
            Frame::Check(vec!["crm".into(), "office-1".into()]),
            Frame::UsageAsk,
            Frame::Usage(Usage { used: 9_500_000_000, cap: 10_000_000_000, resets_at: 1_798_761_600 }),
            Frame::Registered(vec![("many".into(), Outcome::TooMany)]),
            Frame::Open(7, Open { entrance: Entrance::Web, label: "crm".into(), peer, app_ref: None }),
            Frame::Open(8, Open { entrance: Entrance::Share, label: "office".into(), peer: peer6, app_ref: Some([9; 16]) }),
            Frame::Data(7, vec![1, 2, 3]),
            Frame::Window(7, 65536),
            Frame::Fin(7),
            Frame::Reset(7, reset::NO_ROUTE),
            Frame::Ping(42),
            Frame::Pong(42),
            Frame::GoAway(1),
        ]
    }

    #[test]
    fn every_frame_round_trips() {
        for frame in every() {
            assert_eq!(Frame::decode(&frame.encode()), Some(frame.clone()), "{frame:?}");
        }
    }

    #[test]
    fn labels_are_strict() {
        for good in ["a", "crm", "office-1", "0", &"a".repeat(40)] {
            assert!(valid_label(good), "{good}");
        }
        for bad in ["", "-a", "a-", "A", "a.b", "a_b", "한", &"a".repeat(41), "a b"] {
            assert!(!valid_label(bad), "{bad}");
        }
    }

    /// Every prefix, every single-byte change and every extra byte of every frame decodes to
    /// something or nothing — never a panic — and a cut frame is never taken for a whole one.
    #[test]
    fn malformed_frames_are_refused_without_panicking() {
        for frame in every() {
            let bytes = frame.encode();
            for cut in 0..bytes.len() {
                let decoded = Frame::decode(&bytes[..cut]);
                // A shorter DATA is still a DATA of fewer bytes; nothing else survives a cut.
                if !matches!(frame, Frame::Data(..)) {
                    assert_eq!(decoded, None, "{frame:?} cut at {cut}");
                }
            }
            for at in 0..bytes.len() {
                for value in [0u8, 1, 0x7f, 0x80, 0xff] {
                    let mut changed = bytes.clone();
                    changed[at] = value;
                    let _ = Frame::decode(&changed);
                }
            }
            let mut longer = bytes.clone();
            longer.push(0);
            if !matches!(frame, Frame::Data(..)) {
                assert_eq!(Frame::decode(&longer), None, "{frame:?} with a byte more");
            }
        }
        assert_eq!(Frame::decode(&[]), None);
        assert_eq!(Frame::decode(&[DATA, 0, 0, 0, 1]), None, "an empty DATA");
        assert_eq!(Frame::decode(&[PING, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]), None, "a tunnel frame on a stream");
        assert_eq!(Frame::decode(&[FIN, 0, 0, 0, 0]), None, "a stream frame on stream 0");
        let mut big = vec![DATA, 0, 0, 0, 1];
        big.extend(vec![0; DATA_MAX + 1]);
        assert_eq!(Frame::decode(&big), None, "a DATA over the limit");
    }
}

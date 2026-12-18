//! The relay: browsers by TLS server name and Ari Deck guests by
//! label, to the tunnel of the host that holds the label. It reads only what routing needs (a
//! ClientHello's name, a join's label and app) and carries everything else unread.
//!
//! - [`config`] — the config file and the key file.
//! - [`cert`] — the certificate of the relay's own name (and only that name).
//! - [`hello`] — the ClientHello, read just far enough to route.
//! - [`registry`] — which host key holds which label, kept in the state file.
//! - [`limits`] — counters for the relay's bounds.
//! - [`serve`] — the listener: service names through unread, the own name by TLS and WebSocket;
//!   [`Relay`] is the running relay.
//! - [`log`] — plain lines on stderr.

pub mod cert;
pub mod config;
pub mod hello;
pub mod limits;
pub mod log;
pub mod registry;
pub mod serve;
pub mod usage;

pub use serve::Relay;

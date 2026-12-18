//! The relay's wire, shared by the relay program and the deck.
//!
//! - [`noise`] — the host tunnel (Noise IK, the relay's key pinned) and the share join (Noise NK).
//! - [`frame`] — one frame of a tunnel; decoding is strict and never panics.
//! - [`mux`] — the streams over a tunnel, with a window each.
//! - [`ws`] — the WebSocket both go through to the relay, under the relay's own TLS.

pub mod frame;
pub mod mux;
pub mod noise;
pub mod ws;

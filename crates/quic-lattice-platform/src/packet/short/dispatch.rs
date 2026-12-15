//! Connection termination policy for authenticated, owned short packets.

use core::{ops::Range, time::Duration};

use quic_lattice_model::ConnectionTermination;
use quic_lattice_wire::{CloseKind, ConnectionCloseRef, FrameError, FrameRef};

use super::OwnedShortPacket;

/// What a driver may do with an admitted 1-RTT packet.
#[derive(Debug)]
pub enum ShortDispatch<B> {
    /// Connection still open and no connection close was carried.
    Application(OwnedShortPacket<B>),
    /// Authenticated peer close; no other frame is handed to the application.
    PeerClosed(OwnedPeerClose<B>),
    /// Locally closing: the driver may consider resending its close within
    /// its existing path, amplification and rate limits.
    Closing,
    /// Draining or closed: discard the datagram and send nothing.
    Discard,
}

/// A peer close retains the original packet owner, lending only its reason.
#[derive(Debug)]
pub struct OwnedPeerClose<B> {
    packet: OwnedShortPacket<B>,
    kind: CloseKind,
    reason: Range<usize>,
}

impl<B: AsRef<[u8]>> OwnedPeerClose<B> {
    /// Borrows the close fields and exact reason bytes without allocation.
    pub fn frame(&self) -> ConnectionCloseRef<'_> {
        ConnectionCloseRef {
            kind: self.kind,
            reason: &self.packet.payload()[self.reason.clone()],
        }
    }
}

impl<B: AsRef<[u8]>> OwnedShortPacket<B> {
    /// Applies connection termination after authentication and packet-number admission.
    ///
    /// Checks the entire supported frame sequence before accepting a peer
    /// close. On a frame error, the datagram is dropped and no peer close is
    /// applied. This helper neither acknowledges frames nor sends a reply;
    /// the driver remains responsible for path and ACK policy. Drivers may
    /// skip authentication entirely once draining or closed.
    pub fn dispatch_termination(
        self,
        state: &mut ConnectionTermination,
        now: Duration,
        pto: Duration,
    ) -> Result<ShortDispatch<B>, FrameError> {
        state.advance(now);
        if matches!(
            state,
            ConnectionTermination::Draining { .. } | ConnectionTermination::Closed
        ) {
            return Ok(ShortDispatch::Discard);
        }
        let payload = self.payload();
        let mut rest = payload;
        let mut close = None;
        while !rest.is_empty() {
            let (frame, remaining) = FrameRef::parse(rest)?;
            if let FrameRef::ConnectionClose(decoded) = frame
                && close.is_none()
            {
                let end = payload.len() - remaining.len();
                close = Some((decoded.kind, end - decoded.reason.len()..end));
            }
            rest = remaining;
        }
        if let Some((kind, reason)) = close {
            state.peer_close_received(now, pto);
            return Ok(ShortDispatch::PeerClosed(OwnedPeerClose {
                packet: self,
                kind,
                reason,
            }));
        }
        Ok(if state.allows_application() {
            ShortDispatch::Application(self)
        } else {
            ShortDispatch::Closing
        })
    }
}

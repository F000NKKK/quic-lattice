//! Connection-control dispatch for authenticated, owned short packets.

use core::{fmt, ops::Range, time::Duration};

use quic_lattice_model::{
    BufferedConnectionReceive, ConnectionReceiveError, ConnectionTermination, PathChallenges,
    PathProof, ReceiveWindowStorage,
};
use quic_lattice_wire::{
    CloseKind, ConnectionCloseRef, FrameError, FrameRef, PathProbe, StreamControl,
};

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

/// Why application stream frames were not admitted to the connection.
#[derive(Debug)]
pub enum ShortStreamReceiveError {
    /// An invalid or unsupported frame in the application payload.
    Frame(FrameError),
    /// A stream or the connection rejected the frame.
    Receive(ConnectionReceiveError),
}

impl fmt::Display for ShortStreamReceiveError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => fmt::Display::fmt(error, out),
            Self::Receive(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for ShortStreamReceiveError {}

impl<B: AsRef<[u8]>> ShortDispatch<B> {
    /// From the authenticated application disposition, apply STREAM and
    /// RESET_STREAM to already registered receive directions in wire order.
    /// No bytes are delivered on a terminal disposition. The return value
    /// counts newly buffered bytes, not bytes readable after a possible reset.
    ///
    /// Run connection/path control first to validate the frame sequence. This
    /// method borrows the packet and leaves ACK and sending-direction controls
    /// for the driver. If a receive limit or stream state rejects a frame,
    /// earlier frames are not rolled back; the driver must handle the error
    /// before publishing any reads for this datagram.
    pub fn apply_receive_frames<S: ReceiveWindowStorage>(
        &self,
        receiver: &mut BufferedConnectionReceive<S>,
    ) -> Result<usize, ShortStreamReceiveError> {
        let Self::Application(packet) = self else {
            return Ok(0);
        };
        let mut rest = packet.payload();
        let mut added = 0;
        while !rest.is_empty() {
            let (frame, remaining) =
                FrameRef::parse(rest).map_err(ShortStreamReceiveError::Frame)?;
            match frame {
                FrameRef::Stream {
                    id,
                    offset,
                    data,
                    fin,
                } => {
                    added += receiver
                        .receive(id, offset, data, fin)
                        .map_err(ShortStreamReceiveError::Receive)?;
                }
                FrameRef::StreamControl(StreamControl::Reset {
                    id,
                    code,
                    final_size,
                }) => {
                    receiver
                        .reset(id, final_size, code)
                        .map_err(ShortStreamReceiveError::Receive)?;
                }
                _ => {}
            }
            rest = remaining;
        }
        Ok(added)
    }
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
        self.dispatch_control(state, now, pto, None::<fn(&[u8; 8])>)
    }

    /// Surfaces proofs from matching authenticated responses in an open connection.
    ///
    /// Validates the whole frame sequence first. A malformed packet or a
    /// terminal disposition cannot consume a challenge. The callback receives
    /// each matching original send path once. The driver applies the proofs,
    /// handles incoming challenges, and decides whether to migrate.
    /// As with termination-only dispatch, application data keeps its owner.
    pub fn dispatch_path_control<P: Copy + Eq, const N: usize>(
        self,
        state: &mut ConnectionTermination,
        now: Duration,
        pto: Duration,
        challenges: &mut PathChallenges<P, N>,
        mut on_proof: impl FnMut(PathProof<P>),
    ) -> Result<ShortDispatch<B>, FrameError> {
        self.dispatch_control(
            state,
            now,
            pto,
            Some(|data: &[u8; 8]| {
                if let Some(proof) = challenges.accept_authenticated_response(data, now) {
                    on_proof(proof);
                }
            }),
        )
    }

    fn dispatch_control(
        self,
        state: &mut ConnectionTermination,
        now: Duration,
        pto: Duration,
        mut on_response: Option<impl FnMut(&[u8; 8])>,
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
        let mut responses = None;
        while !rest.is_empty() {
            let (frame, remaining) = FrameRef::parse(rest)?;
            if let FrameRef::ConnectionClose(decoded) = frame
                && close.is_none()
            {
                let end = payload.len() - remaining.len();
                close = Some((decoded.kind, end - decoded.reason.len()..end));
            }
            if on_response.is_some()
                && responses.is_none()
                && matches!(frame, FrameRef::PathProbe(PathProbe::Response(_)))
            {
                responses = Some(rest);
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
        if !state.allows_application() {
            return Ok(ShortDispatch::Closing);
        }
        // The validated suffix can be replayed without copying data or
        // allocating an intermediate list. Ordinary packets do not replay.
        if let (Some(mut rest), Some(on_response)) = (responses, &mut on_response) {
            while !rest.is_empty() {
                let (frame, remaining) = FrameRef::parse(rest).expect("frame sequence validated");
                if let FrameRef::PathProbe(PathProbe::Response(data)) = frame {
                    on_response(data);
                }
                rest = remaining;
            }
        }
        Ok(ShortDispatch::Application(self))
    }
}

//! Connection-control dispatch for authenticated, owned short packets.

use core::{fmt, ops::Range, time::Duration};

use quic_lattice_model::{
    BufferedConnectionReceive, ConnectionReceiveError, ConnectionTermination, Direction,
    EndpointRole, InitialCredit, PathChallenges, PathProof, PeerReceiveRegistrationError,
    ReceiveWindowStorage, StreamId, StreamOpening,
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

/// Rejection while installing or applying an authenticated peer receive direction.
#[derive(Debug)]
pub enum ShortPeerReceiveError {
    /// The peer stream could not be admitted or its receive storage was unavailable.
    Registration(PeerReceiveRegistrationError),
    /// The frame could not be decoded or applied to the receive state.
    Stream(ShortStreamReceiveError),
}

impl From<ShortStreamReceiveError> for ShortPeerReceiveError {
    fn from(error: ShortStreamReceiveError) -> Self {
        Self::Stream(error)
    }
}

impl fmt::Display for ShortPeerReceiveError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Registration(error) => fmt::Display::fmt(error, out),
            Self::Stream(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for ShortPeerReceiveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Registration(error) => Some(error),
            Self::Stream(error) => Some(error),
        }
    }
}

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
        self.peer_receive_progress()
            .apply_with(receiver, |_, _| Ok(()))
    }

    /// Keep a receive cursor for this admitted packet while waiting for local
    /// storage, rather than replaying a successfully processed frame prefix.
    pub fn peer_receive_progress(&self) -> PeerReceiveProgress<'_> {
        let remaining = match self {
            Self::Application(packet) => packet.payload(),
            _ => &[],
        };
        PeerReceiveProgress {
            remaining,
            added: 0,
        }
    }

    /// Transfer an application packet and its receive cursor to a driver
    /// queue. Other dispositions are returned unchanged for close handling.
    pub fn into_retained_peer_receive(self) -> Result<RetainedPeerReceive<B>, Self> {
        match self {
            Self::Application(packet) => Ok(RetainedPeerReceive {
                remaining: packet.payload().len(),
                packet,
                added: 0,
            }),
            disposition => Err(disposition),
        }
    }

    /// Admit a new peer receive direction from the authenticated STREAM or
    /// RESET_STREAM that names it, then apply that frame. Existing directions
    /// bypass admission. Supply this endpoint's advertised initial byte credit
    /// and its two peer opening counters, initialized from the local parameters.
    ///
    /// The allocator receives the parsed stream ID only after stream class
    /// and metadata limits pass. It may decline local storage without opening
    /// the stream or accounting the refused frame. Terminal packets never
    /// acquire storage. Earlier frames are not rolled back; the driver must
    /// handle a failure before publishing reads. For transient storage refusal,
    /// retain this disposition rather than admitting the UDP packet again.
    pub fn apply_peer_receive_frames<S: ReceiveWindowStorage>(
        &self,
        receiver: &mut BufferedConnectionReceive<S>,
        local: EndpointRole,
        advertised: InitialCredit,
        peer_bidi: &mut StreamOpening,
        peer_uni: &mut StreamOpening,
        acquire: impl FnMut(StreamId) -> Option<S>,
    ) -> Result<usize, ShortPeerReceiveError> {
        self.peer_receive_progress()
            .apply(receiver, local, advertised, peer_bidi, peer_uni, acquire)
    }
}

/// A receive-only cursor borrowing its authenticated packet. No cloned payload
/// or repeated packet admission is needed while awaiting local storage.
#[must_use]
pub struct PeerReceiveProgress<'a> {
    remaining: &'a [u8],
    added: usize,
}

impl PeerReceiveProgress<'_> {
    /// Apply frames to the same connection receive state and opening counters
    /// on every attempt. On local capacity refusal, the refused frame is
    /// still pending and any successful prefix is not applied again.
    ///
    /// Reports all newly buffered bytes across attempts once the packet is
    /// processed, not bytes readable after a reset. Later calls return zero.
    /// The caller must handle non-retryable frame or protocol errors before
    /// publishing reads. Terminal dispositions are empty.
    pub fn apply<S: ReceiveWindowStorage>(
        &mut self,
        receiver: &mut BufferedConnectionReceive<S>,
        local: EndpointRole,
        advertised: InitialCredit,
        peer_bidi: &mut StreamOpening,
        peer_uni: &mut StreamOpening,
        mut acquire: impl FnMut(StreamId) -> Option<S>,
    ) -> Result<usize, ShortPeerReceiveError> {
        self.apply_with(receiver, |receiver, id| {
            if receiver.stream(id).is_some() {
                return Ok(());
            }
            let opening = match id.direction() {
                Direction::Bidirectional => &mut *peer_bidi,
                Direction::Unidirectional => &mut *peer_uni,
            };
            receiver
                .register_peer_storage_with(id, local, advertised, opening, || acquire(id))
                .map_err(ShortPeerReceiveError::Registration)
        })
    }

    fn apply_with<S, E>(
        &mut self,
        receiver: &mut BufferedConnectionReceive<S>,
        mut prepare: impl FnMut(&mut BufferedConnectionReceive<S>, StreamId) -> Result<(), E>,
    ) -> Result<usize, E>
    where
        S: ReceiveWindowStorage,
        E: From<ShortStreamReceiveError>,
    {
        while !self.remaining.is_empty() {
            let (frame, remaining) =
                FrameRef::parse(self.remaining).map_err(ShortStreamReceiveError::Frame)?;
            match frame {
                FrameRef::Stream {
                    id,
                    offset,
                    data,
                    fin,
                } => {
                    prepare(receiver, id)?;
                    self.added += receiver
                        .receive(id, offset, data, fin)
                        .map_err(ShortStreamReceiveError::Receive)?;
                }
                FrameRef::StreamControl(StreamControl::Reset {
                    id,
                    code,
                    final_size,
                }) => {
                    prepare(receiver, id)?;
                    receiver
                        .reset(id, final_size, code)
                        .map_err(ShortStreamReceiveError::Receive)?;
                }
                _ => {}
            }
            self.remaining = remaining;
        }
        Ok(core::mem::take(&mut self.added))
    }
}

/// An authenticated packet and its receive cursor, movable between driver
/// polls without cloning the payload or borrowing the queue itself. This
/// keeps the original buffer until the driver consumes or drops the packet.
#[must_use]
pub struct RetainedPeerReceive<B> {
    packet: OwnedShortPacket<B>,
    remaining: usize,
    added: usize,
}

impl<B: AsRef<[u8]>> RetainedPeerReceive<B> {
    /// Borrow the original authenticated packet for the driver's other controls.
    pub const fn packet(&self) -> &OwnedShortPacket<B> {
        &self.packet
    }

    /// No receive frame from this packet is pending.
    pub const fn is_complete(&self) -> bool {
        self.remaining == 0
    }

    /// Give the original owner back to the driver, without any further reads.
    pub fn into_packet(self) -> OwnedShortPacket<B> {
        self.packet
    }

    /// Same retry rules as [PeerReceiveProgress::apply], but stores the
    /// resume position as a length, so the owner can park this value by move.
    pub fn apply<S: ReceiveWindowStorage>(
        &mut self,
        receiver: &mut BufferedConnectionReceive<S>,
        local: EndpointRole,
        advertised: InitialCredit,
        peer_bidi: &mut StreamOpening,
        peer_uni: &mut StreamOpening,
        acquire: impl FnMut(StreamId) -> Option<S>,
    ) -> Result<usize, ShortPeerReceiveError> {
        let payload = self.packet.payload();
        let mut progress = PeerReceiveProgress {
            remaining: &payload[payload.len() - self.remaining..],
            added: self.added,
        };
        let result = progress.apply(receiver, local, advertised, peer_bidi, peer_uni, acquire);
        self.remaining = progress.remaining.len();
        self.added = progress.added;
        result
    }
}

/// One route-owned slot for an authenticated packet blocked on receive storage.
///
/// The route must check [Self::can_admit] before opening another application
/// packet or admitting its packet number. An occupied slot must not be used to
/// pause the shared socket; datagrams for other routes can still be dispatched.
/// Drop the slot with the route to reclaim its buffer without applying more frames.
#[must_use]
pub struct RetainedPeerReceiveSlot<B> {
    pending: Option<RetainedPeerReceive<B>>,
}

impl<B> RetainedPeerReceiveSlot<B> {
    /// An empty slot does not allocate or retain a buffer.
    pub const fn new() -> Self {
        Self { pending: None }
    }

    /// The caller can attempt admission through this route.
    pub const fn can_admit(&self) -> bool {
        self.pending.is_none()
    }

    /// Retry within the slot while keeping new packet admission blocked.
    pub fn pending_mut(&mut self) -> Option<&mut RetainedPeerReceive<B>> {
        self.pending.as_mut()
    }

    /// Return the original cursor and release the slot.
    pub const fn take(&mut self) -> Option<RetainedPeerReceive<B>> {
        self.pending.take()
    }
}

impl<B: AsRef<[u8]>> RetainedPeerReceiveSlot<B> {
    /// Park an unfinished cursor without cloning bytes or replacing a prior
    /// packet. Returns the cursor intact if occupied or already complete.
    pub fn try_park(
        &mut self,
        packet: RetainedPeerReceive<B>,
    ) -> Result<(), RetainedPeerReceive<B>> {
        if self.pending.is_some() || packet.is_complete() {
            return Err(packet);
        }
        self.pending = Some(packet);
        Ok(())
    }
}

impl<B> Default for RetainedPeerReceiveSlot<B> {
    fn default() -> Self {
        Self::new()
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

#[cfg(test)]
mod receive_progress_tests {
    use super::*;
    use quic_lattice_model::{ConnectionReceive, VarInt};

    #[test]
    fn transient_refusal_resumes_on_the_same_frame_without_revisiting_prefix() {
        let n = |value| VarInt::new(value).unwrap();
        let first = StreamId::new(0).unwrap();
        let second = StreamId::new(4).unwrap();
        let mut a = [0; 8];
        let mut a_marks = [0; 1];
        let mut b = [0; 8];
        let mut b_marks = [0; 1];
        let mut receiver = ConnectionReceive::new(n(16), 2);
        receiver
            .register(first, &mut a, &mut a_marks, n(8))
            .unwrap();
        receiver
            .register(second, &mut b, &mut b_marks, n(8))
            .unwrap();
        let mut cursor = PeerReceiveProgress {
            remaining: b"\x0a\x00\x01x\x01\x0a\x04\x01y",
            added: 0,
        };
        let mut visited = vec![];
        assert!(matches!(
            cursor.apply_with(&mut receiver, |_, id| {
                visited.push(id);
                if id == second {
                    Err(ShortStreamReceiveError::Receive(
                        ConnectionReceiveError::Capacity,
                    ))
                } else {
                    Ok(())
                }
            }),
            Err(ShortStreamReceiveError::Receive(
                ConnectionReceiveError::Capacity
            ))
        ));
        assert_eq!(receiver.used(), n(1));
        assert_eq!(
            cursor
                .apply_with(&mut receiver, |_, id| {
                    visited.push(id);
                    Ok::<_, ShortStreamReceiveError>(())
                })
                .unwrap(),
            2
        );
        assert_eq!(visited, [first, second, second]);
        assert_eq!(receiver.used(), n(2));
        assert_eq!(receiver.stream(first).unwrap().front(), b"x");
        assert_eq!(receiver.stream(second).unwrap().front(), b"y");
        assert_eq!(
            cursor
                .apply_with::<_, ShortStreamReceiveError>(&mut receiver, |_, _| unreachable!())
                .unwrap(),
            0
        );
    }
}

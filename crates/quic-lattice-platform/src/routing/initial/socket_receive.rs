use async_lattice::runtime::{race::Either, timer::Clock};
use core::{fmt, future::Future, pin::Pin};
use std::time::Instant;

use quic_lattice_model::{
    AckEvidence, AckHistory, LocalConnectionIds, ReceiveWindowStorage, V1_MAX_CONNECTION_ID_LEN,
};
use quic_lattice_wire::{V1PacketError, V1PacketKind, V1PacketRef};
use tls_lattice::rustls::{RustlsServer, crypto::CryptoProvider, quic::Keys};

use crate::packet::{
    BufferedRustlsCryptoReceive, CryptoSendFlight, ReceivedLongPacket, SentCryptoLong,
    V1LongPacketMut,
};
use crate::routing::route_existing_v1_long;

use super::aliases::wait_until_receive;
use super::{
    BufferedPendingInitialTls, InitialAdmissionError, InitialDatagram, InitialHandshakeSlots,
    InitialPath, InitialWait, OpenClientInitialError, OriginalInitialRoute, OriginalInitialRoutes,
    PendingInitial, PendingInitialTlsError, PromoteInitialRouteError, RegisterInitialRouteError,
    RoutedInitialMut, StartInitialTlsError, TakeInitialRouteError, split_client_initial,
};

/// One turn of a socket owner that also drives connection timers.
#[derive(Debug, PartialEq, Eq)]
pub enum InitialDriverWait<T> {
    /// Output of the same caller-owned receive, including any transport error.
    Received(T),
    /// The clock won. All elapsed original aliases were retired before return.
    Timer {
        /// Original Initial owners retired in this turn.
        expired_originals: usize,
        /// Pending issued-CID hints removed while reclaiming the aliases.
        removed_hints: usize,
        /// The supplied driver deadline is due at the observed time.
        driver_due: bool,
    },
}

/// Dedicated storage and policy values for a tag-verified, newly admitted Initial.
pub struct InitialTlsConfig<'server, S> {
    /// TLS configuration compatible with the supplied Initial key provider.
    pub server: &'server RustlsServer,
    /// Encoded server QUIC transport parameters for this accepted connection.
    pub transport_parameters: Vec<u8>,
    /// Exclusive Initial receive storage; may own a bounded buffer lease.
    pub receive: BufferedRustlsCryptoReceive<S>,
    /// Absolute pending-handshake deadline. It is not refreshed by later packets.
    pub deadline: Instant,
}

/// Result for one original pre-Retry Initial read from the caller's UDP socket.
pub enum InitialTlsDatagram<'packet> {
    /// Existing alias, but the original deadline elapsed before this dispatch.
    Expired,
    /// Admission or issued-alias lookup refused; bytes untouched.
    Refused,
    /// First packet opened, but the owner could not provision its TLS state.
    NoSession,
    /// New session published, or one packet admitted on an existing session.
    Received(ReceivedInitialTls<'packet>),
}

/// Packet result plus any unprocessed coalesced suffix in the same receive buffer.
pub struct ReceivedInitialTls<'packet> {
    /// An admitted packet or a duplicate/retired packet number.
    pub packet: ReceivedLongPacket<'packet>,
    /// Bytes after the packet; the caller must route them separately.
    pub remaining: &'packet mut [u8],
    /// Count of contiguous Initial CRYPTO bytes actually delivered to TLS.
    pub delivered: usize,
    /// True only when this read started and published a new pending route.
    pub started: bool,
}

/// Why the original-Initial UDP receive could not advance.
#[derive(Debug)]
pub enum InitialTlsDispatchError {
    /// Framing, original-Initial open, or handshake capacity refusal.
    Admission(InitialAdmissionError),
    /// TLS startup or first CRYPTO feed failed; no route was published.
    Start(StartInitialTlsError),
    /// Existing route rejected the packet; fatal TLS errors require retirement.
    Continue(PendingInitialTlsError),
    /// The completed first receive could not be published within the route limits.
    Register(RegisterInitialRouteError),
}

impl fmt::Display for InitialTlsDispatchError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => fmt::Display::fmt(error, out),
            Self::Start(error) => fmt::Display::fmt(error, out),
            Self::Continue(error) => fmt::Display::fmt(error, out),
            Self::Register(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for InitialTlsDispatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Admission(error) => error,
            Self::Start(error) => error,
            Self::Continue(error) => error,
            Self::Register(error) => error,
        })
    }
}

/// The verified owner's independent Handshake receive space.
pub struct HandshakeReceive<'space, S, const ACKS: usize> {
    /// Handshake secrets for this connection generation, not Initial keys.
    pub keys: &'space Keys,
    /// Handshake packet-number history.
    pub history: &'space mut AckHistory<ACKS>,
    /// Reserved Handshake CRYPTO reassembly storage.
    pub crypto: &'space mut BufferedRustlsCryptoReceive<S>,
}

/// The issued route's Handshake receive storage and matching send history.
pub struct RecoveringHandshakeReceive<'space, S, const ACKS: usize> {
    /// Keys, admitted packet numbers and receive storage for this owner.
    pub receive: HandshakeReceive<'space, S, ACKS>,
    /// Exact flight for the same owner generation and Handshake number space.
    pub flight: &'space mut CryptoSendFlight,
}

/// Dispatch of one Handshake packet to an already admitted TLS connection.
pub enum HandshakeTlsDatagram<'packet> {
    /// The original owner's deadline elapsed; no packet bytes were changed.
    Expired,
    /// No matching live issued route or receive space; no packet bytes were changed.
    Refused,
    /// This packet was authenticated and classified in the existing TLS session.
    Received(ReceivedHandshakeTls<'packet>),
}

/// Handshake packet and untouched coalesced suffix in the original read buffer.
pub struct ReceivedHandshakeTls<'packet> {
    /// New authenticated packet or duplicate/retired packet number.
    pub packet: ReceivedLongPacket<'packet>,
    /// Remaining bytes; apply the correct route and space checks before using them.
    pub remaining: &'packet mut [u8],
    /// Count of contiguous Handshake CRYPTO bytes actually delivered to TLS.
    pub delivered: usize,
}

/// Failure to receive a Handshake packet on a pending route.
#[derive(Debug)]
pub enum HandshakeTlsDispatchError {
    /// Invalid or truncated UDP framing, before packet protection was opened.
    Framing(V1PacketError),
    /// Protection or CRYPTO/TLS processing failed; fatal TLS errors require retirement.
    Continue(PendingInitialTlsError),
}

impl fmt::Display for HandshakeTlsDispatchError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Framing(error) => fmt::Display::fmt(error, out),
            Self::Continue(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for HandshakeTlsDispatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Framing(error) => error,
            Self::Continue(error) => error,
        })
    }
}

/// Caller-owned state for tag-verified original Initials.
pub type PendingInitialTlsRoutes<S, T> =
    OriginalInitialRoutes<PendingInitial<BufferedPendingInitialTls<S, T>>>;

/// A server-issued CID's reference to a still-live original Initial owner.
///
/// This is a lookup hint, not a second TLS session or proof of peer identity.
/// Supply connection generations that cannot repeat while an issued alias
/// can remain in the index. Reclaim hints with the original-route lifecycle
/// methods rather than keeping them in the live issued index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingIssuedInitial<G> {
    path: InitialPath,
    original_id: [u8; V1_MAX_CONNECTION_ID_LEN],
    len: usize,
    generation: G,
}

impl<G> PendingIssuedInitial<G> {
    /// Generation to match when retiring a pending issued hint.
    pub const fn generation(&self) -> &G {
        &self.generation
    }
}

impl<S: ReceiveWindowStorage, T> PendingInitialTlsRoutes<S, T> {
    /// Add a locally issued CID without removing the client's original alias.
    /// The listener owns the resulting table entry and must retire it on expiry
    /// or completion. Only a live, healthy route can publish a hint.
    pub fn bind_issued_initial<const WIDTH: usize, G>(
        &self,
        path: InitialPath,
        original_id: &[u8],
        now: Instant,
        issued: &mut LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        issued_id: [u8; WIDTH],
        generation: impl FnOnce(&T) -> Option<G>,
    ) -> Result<(), PromoteInitialRouteError> {
        issued.try_register_with(issued_id, || {
            use PromoteInitialRouteError::Original;
            let source = match self.lookup(path, original_id, now) {
                OriginalInitialRoute::Missing => {
                    return Err(Original(TakeInitialRouteError::Missing));
                }
                OriginalInitialRoute::Expired => {
                    return Err(Original(TakeInitialRouteError::Expired));
                }
                OriginalInitialRoute::Pending(source) => source.context(),
            };
            let generation = source
                .tls()
                .and_then(|_| generation(source.context()))
                .ok_or(Original(TakeInitialRouteError::StaleOwner))?;
            let mut id = [0; V1_MAX_CONNECTION_ID_LEN];
            id[..original_id.len()].copy_from_slice(original_id);
            Ok(PendingIssuedInitial {
                path,
                original_id: id,
                len: original_id.len(),
                generation,
            })
        })
    }

    /// Hand off completed server TLS using an existing issued hint. The hint
    /// identifies the original path and the driver checks its generation.
    /// Full or conflicting live storage leaves the pending route and hints
    /// intact. A successful handoff reclaims all hints for that original
    /// alias and returns the listener's handshake permit. The live entry
    /// still owns the TLS state and receive storage; the driver owns 1-RTT
    /// keys, path validation and application scheduling.
    ///
    /// An absent hint returns `Original(Missing)`; an unhealthy, incomplete
    /// or mismatching pending owner returns `Original(StaleOwner)`.
    pub fn promote_issued_initial_tls<const WIDTH: usize, G>(
        &mut self,
        now: Instant,
        pending: &mut LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        live: &mut LocalConnectionIds<BufferedPendingInitialTls<S, T>, WIDTH>,
        issued_id: [u8; WIDTH],
        is_current: impl FnOnce(&T, &G) -> bool,
    ) -> Result<(), PromoteInitialRouteError> {
        self.promote_issued_initial_tls_into(now, pending, live, issued_id, is_current, |tls| tls)
    }

    /// Convert a completed handshake into the driver's live route directly
    /// in the issued-CID table. This uses the same expiry, TLS readiness and
    /// generation checks as [Self::promote_issued_initial_tls]. A full or
    /// conflicting live table never calls the converter.
    ///
    /// The converter takes the unique TLS owner after its pending aliases
    /// and handshake permit are retired, using an already reserved live
    /// slot. It may keep the original receive storage or move just the
    /// values needed for established traffic. Prepare any fallible driver
    /// state before calling: conversion cannot return a rollback request.
    pub fn promote_issued_initial_tls_into<const WIDTH: usize, G, L>(
        &mut self,
        now: Instant,
        pending: &mut LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        live: &mut LocalConnectionIds<L, WIDTH>,
        issued_id: [u8; WIDTH],
        is_current: impl FnOnce(&T, &G) -> bool,
        into_live: impl FnOnce(BufferedPendingInitialTls<S, T>) -> L,
    ) -> Result<(), PromoteInitialRouteError> {
        use PromoteInitialRouteError::Original;
        if pending.lookup(&issued_id).is_none() {
            return Err(Original(TakeInitialRouteError::Missing));
        }
        live.try_register_with(issued_id, || {
            let hint = pending
                .lookup(&issued_id)
                .ok_or(Original(TakeInitialRouteError::Missing))?;
            let (path, id, len) = (hint.path, hint.original_id, hint.len);
            let original = &id[..len];
            let owner = self
                .take_pending(path, original, now, |owner| {
                    let owner = owner.context();
                    owner.tls().is_some_and(|tls| !tls.is_handshaking())
                        && is_current(owner.context(), &hint.generation)
                })
                .map_err(Original)?;
            pending.retain(|hint| hint.path != path || &hint.original_id[..hint.len] != original);
            Ok(into_live(owner.into_context()))
        })
    }

    /// Reclaim pending issued hints after original routing changes: fatal TLS
    /// failure, cancellation, or successful promotion to the separate live table.
    /// Also discard hints whose path and original ID now belong to a newer
    /// generation. This scans the bounded hint table, never opens packets and
    /// does not remove original routes or touch the live issued index.
    pub fn prune_issued_initials<const WIDTH: usize, G>(
        &self,
        now: Instant,
        issued: &mut LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        mut is_current: impl FnMut(&T, &G) -> bool,
    ) -> usize {
        issued.retain(|hint| {
            let OriginalInitialRoute::Pending(owner) =
                self.lookup(hint.path, &hint.original_id[..hint.len], now)
            else {
                return false;
            };
            let owner = owner.context();
            owner.tls().is_some() && is_current(owner.context(), &hint.generation)
        })
    }

    /// Retire expired original routes and their issued hints together on a
    /// timer tick. Returns (original routes, pending issued hints) removed.
    /// No hint scan occurs before the first original route expires.
    pub fn evict_expired_issued<const WIDTH: usize, G>(
        &mut self,
        now: Instant,
        issued: &mut LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        is_current: impl FnMut(&T, &G) -> bool,
    ) -> (usize, usize) {
        let expired = self.evict_expired(now);
        let pruned = if expired == 0 {
            0
        } else {
            self.prune_issued_initials(now, issued, is_current)
        };
        (expired, pruned)
    }

    /// Wait for a socket receive or retire expired Initial owners and pending
    /// issued hints in one timer turn. Live issued routes are not involved.
    ///
    /// Expiry is biased as in [Self::wait_for_receive]. The count in
    /// [InitialWait::Expired] is the number of original owners retired, not
    /// the size of the issued hint table. The caller retains the pinned
    /// receive and can poll it again. No socket or task is started.
    pub async fn wait_for_receive_with_issued<F: Future + ?Sized, const WIDTH: usize, G>(
        &mut self,
        clock: &impl Clock,
        receive: Pin<&mut F>,
        issued: &mut LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        is_current: impl FnMut(&T, &G) -> bool,
    ) -> InitialWait<F::Output> {
        self.wait_for_receive_retiring(clock, receive, |routes, now| {
            routes.evict_expired_issued(now, issued, is_current).0
        })
        .await
    }

    /// Race the next pending admission expiry and a caller-selected driver
    /// deadline (for example, loss detection or PTO) against one pinned
    /// receive. Reclaim expired aliases before returning a timer event; if
    /// both deadlines are due the same result reports both. The driver owns
    /// all recovery actions and must recompute its deadline after progress.
    /// No socket is opened and the existing receive remains reusable until
    /// it returns an output.
    pub async fn wait_for_receive_or_driver_deadline<F: Future + ?Sized, const WIDTH: usize, G>(
        &mut self,
        clock: &impl Clock,
        receive: Pin<&mut F>,
        issued: &mut LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        driver_deadline: Option<Instant>,
        is_current: impl FnMut(&T, &G) -> bool,
    ) -> InitialDriverWait<F::Output> {
        let deadline = self
            .next_deadline()
            .into_iter()
            .chain(driver_deadline)
            .min();
        match wait_until_receive(clock, receive, deadline).await {
            Either::Second(value) => InitialDriverWait::Received(value),
            Either::First(now) => {
                let (expired_originals, removed_hints) =
                    self.evict_expired_issued(now, issued, is_current);
                InitialDriverWait::Timer {
                    expired_originals,
                    removed_hints,
                    driver_due: driver_deadline.is_some_and(|deadline| deadline <= now),
                }
            }
        }
    }

    /// Receive a Handshake sent to the pending owner's issued CID. Check packet
    /// kind, exact path and the original deadline before asking the driver for
    /// the live generation's Handshake space. A miss cannot admit a new attempt.
    /// The selector must reject stale generations, and may deny unready spaces.
    /// This method does not validate path migration or promote a completed route.
    pub fn receive_issued_handshake_tls<
        'packet,
        'space,
        const WIDTH: usize,
        G,
        H: ReceiveWindowStorage + 'space,
        const ACKS: usize,
    >(
        &mut self,
        issued: &LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        datagram: &'packet mut [u8],
        metadata: InitialDatagram,
        select: impl FnOnce(&T, &G) -> Option<HandshakeReceive<'space, H, ACKS>>,
    ) -> Result<HandshakeTlsDatagram<'packet>, HandshakeTlsDispatchError> {
        self.dispatch_issued_handshake_tls(
            issued,
            datagram,
            metadata,
            |owner, generation, packet| {
                let Some(space) = select(owner.context(), generation) else {
                    return Ok(None);
                };
                owner
                    .receive_handshake(packet, space.keys, space.history, space.crypto)
                    .map(Some)
            },
        )
    }

    /// Use the same issued path and CID validation, and also reconcile
    /// authenticated ACKs with this generation's exact Handshake send flight.
    /// A selector miss, duplicate, or rejected ACK triggers no recovery callbacks.
    pub fn receive_issued_handshake_tls_with_recovery<
        'packet,
        'space,
        const WIDTH: usize,
        G,
        H: ReceiveWindowStorage + 'space,
        const ACKS: usize,
    >(
        &mut self,
        issued: &LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        datagram: &'packet mut [u8],
        metadata: InitialDatagram,
        select: impl FnOnce(&T, &G) -> Option<RecoveringHandshakeReceive<'space, H, ACKS>>,
        on_acked: impl FnMut(SentCryptoLong),
        on_evidence: impl FnMut(AckEvidence),
    ) -> Result<HandshakeTlsDatagram<'packet>, HandshakeTlsDispatchError> {
        self.dispatch_issued_handshake_tls(
            issued,
            datagram,
            metadata,
            |owner, generation, packet| {
                let Some(space) = select(owner.context(), generation) else {
                    return Ok(None);
                };
                let receive = space.receive;
                owner
                    .receive_handshake_with_recovery(
                        packet,
                        (receive.keys, receive.history, receive.crypto),
                        space.flight,
                        on_acked,
                        on_evidence,
                    )
                    .map(Some)
            },
        )
    }

    fn dispatch_issued_handshake_tls<'packet, const WIDTH: usize, G>(
        &mut self,
        issued: &LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        datagram: &'packet mut [u8],
        metadata: InitialDatagram,
        receive: impl FnOnce(
            &mut BufferedPendingInitialTls<S, T>,
            &G,
            V1LongPacketMut<'packet>,
        ) -> Result<
            Option<(ReceivedLongPacket<'packet>, usize)>,
            PendingInitialTlsError,
        >,
    ) -> Result<HandshakeTlsDatagram<'packet>, HandshakeTlsDispatchError> {
        let routed = route_existing_v1_long(issued, datagram, metadata.truncated)
            .map_err(HandshakeTlsDispatchError::Framing)?;
        let Some(routed) = routed.filter(|routed| {
            routed.route.path == metadata.path && routed.packet.kind() == V1PacketKind::Handshake
        }) else {
            return Ok(HandshakeTlsDatagram::Refused);
        };
        let hint = routed.route;
        let owner = match self.lookup_mut(hint.path, &hint.original_id[..hint.len], metadata.now) {
            OriginalInitialRoute::Missing => return Ok(HandshakeTlsDatagram::Refused),
            OriginalInitialRoute::Expired => return Ok(HandshakeTlsDatagram::Expired),
            OriginalInitialRoute::Pending(owner) => owner.context_mut(),
        };
        if owner.tls().is_none() {
            return Err(HandshakeTlsDispatchError::Continue(
                PendingInitialTlsError::Failed,
            ));
        }
        let Some((packet, delivered)) = receive(owner, &hint.generation, routed.packet)
            .map_err(HandshakeTlsDispatchError::Continue)?
        else {
            return Ok(HandshakeTlsDatagram::Refused);
        };
        Ok(HandshakeTlsDatagram::Received(ReceivedHandshakeTls {
            packet,
            remaining: routed.remaining,
            delivered,
        }))
    }

    /// Receive an Initial sent to a server-issued CID on its original path.
    /// A miss or stale generation does not admit a new attempt. The original
    /// TLS state, Initial keys, ACK history and deadline are reused.
    /// Route any non-Initial or coalesced packets in their own packet space.
    pub fn receive_issued_initial_tls<'packet, const WIDTH: usize, G>(
        &mut self,
        issued: &LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        datagram: &'packet mut [u8],
        metadata: InitialDatagram,
        is_current: impl FnOnce(&T, &G) -> bool,
    ) -> Result<InitialTlsDatagram<'packet>, InitialTlsDispatchError> {
        self.dispatch_issued_initial_tls(issued, datagram, metadata, |owner, generation, packet| {
            if !is_current(owner.context(), generation) {
                return Ok(None);
            }
            owner.receive(packet).map(Some)
        })
    }

    /// Receive an issued-CID Initial with the selected generation's Initial
    /// send flight. The original alias is not reopened and the original
    /// Initial keys, receive history, and TLS session remain authoritative.
    /// A selector miss or duplicate triggers no send-recovery callbacks.
    pub fn receive_issued_initial_tls_with_recovery<'packet, 'space, const WIDTH: usize, G>(
        &mut self,
        issued: &LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        datagram: &'packet mut [u8],
        metadata: InitialDatagram,
        select: impl FnOnce(&T, &G) -> Option<&'space mut CryptoSendFlight>,
        on_acked: impl FnMut(SentCryptoLong),
        on_evidence: impl FnMut(AckEvidence),
    ) -> Result<InitialTlsDatagram<'packet>, InitialTlsDispatchError> {
        self.dispatch_issued_initial_tls(issued, datagram, metadata, |owner, generation, packet| {
            let Some(flight) = select(owner.context(), generation) else {
                return Ok(None);
            };
            owner
                .receive_initial_with_recovery(packet, flight, on_acked, on_evidence)
                .map(Some)
        })
    }

    fn dispatch_issued_initial_tls<'packet, const WIDTH: usize, G>(
        &mut self,
        issued: &LocalConnectionIds<PendingIssuedInitial<G>, WIDTH>,
        datagram: &'packet mut [u8],
        metadata: InitialDatagram,
        receive: impl FnOnce(
            &mut BufferedPendingInitialTls<S, T>,
            &G,
            V1LongPacketMut<'packet>,
        ) -> Result<
            Option<(ReceivedLongPacket<'packet>, usize)>,
            PendingInitialTlsError,
        >,
    ) -> Result<InitialTlsDatagram<'packet>, InitialTlsDispatchError> {
        // The v1 original-ID minimum does not constrain a locally issued CID.
        let initial = split_client_initial(datagram, metadata.truncated, 0, |header| {
            issued.lookup(header.destination_id())
        })
        .map_err(|error| {
            InitialTlsDispatchError::Admission(InitialAdmissionError::Initial(
                OpenClientInitialError::Framing(error),
            ))
        })?;
        let Some(hint) = initial.context.filter(|hint| hint.path == metadata.path) else {
            return Ok(InitialTlsDatagram::Refused);
        };
        let owner = match self.lookup_mut(hint.path, &hint.original_id[..hint.len], metadata.now) {
            OriginalInitialRoute::Missing => return Ok(InitialTlsDatagram::Refused),
            OriginalInitialRoute::Expired => return Ok(InitialTlsDatagram::Expired),
            OriginalInitialRoute::Pending(owner) => owner.context_mut(),
        };
        let Some((packet, delivered)) = receive(owner, &hint.generation, initial.packet)
            .map_err(InitialTlsDispatchError::Continue)?
        else {
            return Ok(InitialTlsDatagram::Refused);
        };
        Ok(InitialTlsDatagram::Received(ReceivedInitialTls {
            packet,
            remaining: initial.remaining,
            delivered,
            started: false,
        }))
    }
}

impl InitialHandshakeSlots {
    /// Receives a pre-Retry Initial in place. A miss runs admission policy,
    /// verifies the packet, then provisions and publishes one TLS route. The
    /// original ID is copied from the validated prefix, never supplied by policy.
    ///
    /// An existing route ignores both callbacks and advances the same TLS
    /// session. A tag failure never advances history or TLS; a fatal verified
    /// error leaves that route unusable until the socket owner retires it.
    /// No socket, ACK, Retry, or issued-CID promotion is managed here.
    pub fn receive_initial_tls<'packet, 'server, S: ReceiveWindowStorage, T>(
        &self,
        routes: &mut PendingInitialTlsRoutes<S, T>,
        datagram: &'packet mut [u8],
        metadata: InitialDatagram,
        provider: &CryptoProvider,
        admit: impl FnOnce(V1PacketRef<'_>) -> Option<T>,
        provision: impl FnOnce(&T) -> Option<InitialTlsConfig<'server, S>>,
    ) -> Result<InitialTlsDatagram<'packet>, InitialTlsDispatchError> {
        let mut id = [0; V1_MAX_CONNECTION_ID_LEN];
        let mut id_len = 0;
        let result = self
            .try_route_or_open_mut(routes, datagram, metadata, provider, |header| {
                let context = admit(header)?;
                let original = header.destination_id();
                id_len = original.len();
                id[..id_len].copy_from_slice(original);
                Some(context)
            })
            .map_err(InitialTlsDispatchError::Admission)?;
        let received = match result {
            RoutedInitialMut::Expired => return Ok(InitialTlsDatagram::Expired),
            RoutedInitialMut::Refused => return Ok(InitialTlsDatagram::Refused),
            RoutedInitialMut::Existing(routed) => {
                let (packet, delivered) = routed
                    .context
                    .context_mut()
                    .receive(routed.packet)
                    .map_err(InitialTlsDispatchError::Continue)?;
                ReceivedInitialTls {
                    packet,
                    remaining: routed.remaining,
                    delivered,
                    started: false,
                }
            }
            RoutedInitialMut::New(opened) => {
                let Some(config) = provision(opened.context().context()) else {
                    return Ok(InitialTlsDatagram::NoSession);
                };
                if metadata.now >= config.deadline {
                    return Err(InitialTlsDispatchError::Register(
                        RegisterInitialRouteError::Expired,
                    ));
                }
                let started = opened
                    .start_pending_tls(config.server, config.transport_parameters, config.receive)
                    .map_err(InitialTlsDispatchError::Start)?;
                routes
                    .register(
                        metadata.path,
                        &id[..id_len],
                        metadata.now,
                        config.deadline,
                        started.pending,
                    )
                    .map_err(InitialTlsDispatchError::Register)?;
                ReceivedInitialTls {
                    packet: ReceivedLongPacket::New(started.packet),
                    remaining: started.remaining,
                    delivered: started.delivered,
                    started: true,
                }
            }
        };
        Ok(InitialTlsDatagram::Received(received))
    }
}

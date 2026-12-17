//! Existing-connection dispatch before packet protection is opened.

use quic_lattice_model::{AckHistory, LocalConnectionIds};
use quic_lattice_wire::{HeaderError, LongHeaderRef, ShortHeaderRef, V1PacketError};

use crate::packet::{
    LongPacketProtection, ReceiveShortPacketError, ReceivedShortPacket, V1LongPacketMut,
    receive_v1_short,
};

mod initial;
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
pub use initial::{
    BufferedPendingInitialTls, InitialAdmissionError, InitialDatagram, InitialHandshakeSlots,
    LongTlsQueueProgress, OpenClientInitialError, OpenedClientInitial, PendingInitial,
    PendingInitialTls, PendingInitialTlsError, PendingLongTlsOutput, PendingLongTlsOutputError,
    PendingLongTlsProbe, PendingLongTlsQueue, PendingLongTlsSend, RoutedInitial, RoutedInitialMut,
    StartInitialTlsError, StartedBufferedPendingInitialTls, StartedInitialTls,
    StartedPendingInitialTls, open_first_client_initial,
};
pub use initial::{ClientInitialError, FirstClientInitial, split_first_client_initial};
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
pub use initial::{
    HandshakeReceive, HandshakeTlsDatagram, HandshakeTlsDispatchError, InitialDriverWait,
    InitialTlsConfig, InitialTlsDatagram, InitialTlsDispatchError, PendingInitialTlsRoutes,
    PendingIssuedInitial, ReceivedHandshakeTls, ReceivedInitialTls, RecoveringHandshakeReceive,
};
pub use initial::{
    InitialPath, InitialWait, OriginalInitialRoute, OriginalInitialRoutes,
    PromoteInitialRouteError, RegisterInitialRouteError, TakeInitialRouteError,
};

pub use crate::packet::short::{
    RoutedShortAdmission, RoutedShortAdmissionMut, RoutedShortError, ShortReceiveContext,
    receive_routed_v1_short_owned, receive_routed_v1_short_owned_mut,
};

/// Reads the first v1 packet's destination ID and borrows its route handle.
///
/// A miss never allocates a connection. Pass the transport's truncation flag
/// even if the remaining prefix would suffice for lookup. A long header with
/// another version (including Version Negotiation) goes to separate endpoint
/// policy, not this v1 route. The driver must authenticate the packet, enforce
/// path policy, and validate each subsequent coalesced packet's destination.
pub fn route_existing_v1<'a, T, const WIDTH: usize>(
    routes: &'a LocalConnectionIds<T, WIDTH>,
    datagram: &[u8],
    truncated: bool,
) -> Result<Option<&'a T>, HeaderError> {
    if truncated {
        return Err(HeaderError::Truncated);
    }
    let first = *datagram.first().ok_or(HeaderError::Truncated)?;
    let id = if first & 0x80 == 0 {
        ShortHeaderRef::parse_v1(datagram, WIDTH)?.destination_id()
    } else {
        LongHeaderRef::parse(datagram)?
            .validate_v1_ids()?
            .destination_id()
    };
    Ok(routes.lookup(id))
}

/// A length-bounded first long packet selected for an existing connection.
#[derive(Debug)]
pub struct RoutedLongPrefix<'r, 'p, T> {
    /// Handle selected by the first cleartext destination ID.
    pub route: &'r T,
    /// Exact issued ID; use this ID, not another alias of the same handle,
    /// when validating the remaining packets of the same datagram.
    pub destination: &'r [u8],
    /// The first packet, still protected and borrowing its original buffer.
    pub packet: V1LongPacketMut<'p>,
    /// Bytes after the packet, untouched and borrowing the same datagram.
    pub remaining: &'p mut [u8],
}

impl<'r, 'p, T> RoutedLongPrefix<'r, 'p, T> {
    /// Leaves the first packet independently borrowable while binding the suffix
    /// to exactly this datagram's destination ID.
    pub fn into_packets(self) -> (V1LongPacketMut<'p>, RoutedV1Tail<'r, 'p>) {
        (
            self.packet,
            RoutedV1Tail {
                destination: self.destination,
                remaining: self.remaining,
            },
        )
    }
}

/// A coalesced suffix bound to the initial packet's exact destination.
#[derive(Debug)]
pub struct RoutedV1Tail<'r, 'p> {
    destination: &'r [u8],
    remaining: &'p mut [u8],
}

/// Result of considering one long-header packet of the bound suffix.
#[derive(Debug)]
pub enum RoutedLongTailStep<'p> {
    /// The suffix is empty or starts with its final short packet.
    NoLongPacket,
    /// This packet used a different ID; only its own bytes were skipped.
    DifferentDestination,
    /// An exactly matching packet to authenticate in its chosen space.
    Packet(V1LongPacketMut<'p>),
}

impl<'p> RoutedV1Tail<'_, 'p> {
    /// Whether there are any bytes left in this datagram.
    pub fn is_empty(&self) -> bool {
        self.remaining.is_empty()
    }

    /// Checks the next long packet once, without re-routing an alias.
    /// On a framing error no later packet boundary is trusted.
    pub fn next_long(&mut self) -> Result<RoutedLongTailStep<'p>, V1PacketError> {
        if self.remaining.first().is_none_or(|first| first & 0x80 == 0) {
            return Ok(RoutedLongTailStep::NoLongPacket);
        }
        let input = core::mem::take(&mut self.remaining);
        let (packet, remaining) = V1LongPacketMut::split_for_destination(input, self.destination)?;
        self.remaining = remaining;
        Ok(packet.map_or(
            RoutedLongTailStep::DifferentDestination,
            RoutedLongTailStep::Packet,
        ))
    }

    /// Consumes the terminal short packet with the same connection-ID check.
    /// The caller supplies application-space keys and history for the selected
    /// route; Handshake or Initial keys cannot be inferred here.
    pub fn receive_short<P: LongPacketProtection, const N: usize>(
        self,
        history: &mut AckHistory<N>,
        expected_phase: bool,
        protection: &P,
    ) -> Result<Option<ReceivedShortPacket<'p>>, ReceiveShortPacketError<P::Error>> {
        if self.remaining.is_empty() {
            return Ok(None);
        }
        receive_v1_short(
            self.remaining,
            self.destination,
            history,
            expected_phase,
            protection,
        )
        .map(Some)
    }
}

/// Selects a known route and splits the first protected v1 long packet in one parse.
/// A miss discards the datagram without choosing keys or creating a connection.
/// Retry, Version Negotiation and the first unknown Initial belong to endpoint
/// policy. The caller must enforce path policy and authenticate each packet in
/// its packet-number space. For following long packets, call
/// [`V1LongPacketMut::split_for_destination`] with the returned exact ID.
pub fn route_existing_v1_long<'r, 'p, T, const WIDTH: usize>(
    routes: &'r LocalConnectionIds<T, WIDTH>,
    datagram: &'p mut [u8],
    truncated: bool,
) -> Result<Option<RoutedLongPrefix<'r, 'p, T>>, V1PacketError> {
    if truncated {
        return Err(HeaderError::Truncated.into());
    }
    let (packet, remaining, selected) = V1LongPacketMut::split_projected(datagram, |prefix| {
        routes.lookup_entry(prefix.destination_id())
    })?;
    Ok(selected.map(|(destination, route)| RoutedLongPrefix {
        route,
        destination,
        packet,
        remaining,
    }))
}

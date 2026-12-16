//! Existing-connection dispatch before packet protection is opened.

use quic_lattice_model::LocalConnectionIds;
use quic_lattice_wire::{HeaderError, LongHeaderRef, ShortHeaderRef, V1PacketError};

use crate::packet::V1LongPacketMut;

pub use crate::packet::short::{
    RoutedShortAdmission, RoutedShortError, ShortReceiveContext, receive_routed_v1_short_owned,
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
    let (packet, remaining, selected) =
        V1LongPacketMut::split_projected(datagram, |id| routes.lookup_entry(id))?;
    Ok(selected.map(|(destination, route)| RoutedLongPrefix {
        route,
        destination,
        packet,
        remaining,
    }))
}

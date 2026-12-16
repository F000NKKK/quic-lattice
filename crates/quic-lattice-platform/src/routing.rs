//! Existing-connection dispatch before packet protection is opened.

use quic_lattice_model::LocalConnectionIds;
use quic_lattice_wire::{HeaderError, LongHeaderRef, ShortHeaderRef};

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

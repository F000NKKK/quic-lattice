//! Stateless first-client-Initial framing for the server side.

use core::fmt;
use quic_lattice_model::V1_MIN_DATAGRAM_BYTES;
use quic_lattice_wire::{V1PacketError, V1PacketKind, V1PacketRef};

use crate::packet::V1LongPacketMut;

const MIN_ORIGINAL_DCID: usize = 8;
// RFC 9001 §5.4.2: 16-byte AES sample starts after the four candidate PN bytes.
const MIN_INITIAL_PROTECTED_BYTES: usize = 4 + 16;

/// Refusal before first-client-Initial policy or cryptography.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientInitialError {
    /// The socket truncated the datagram.
    Truncated,
    /// The UDP payload is below the v1 minimum, regardless of packet size.
    DatagramTooSmall,
    /// The first packet cannot be delimited as a protected v1 long packet.
    Packet(V1PacketError),
    /// A valid protected long packet is not an Initial.
    NotInitial,
    /// The original destination ID does not meet the client-first-use limit.
    DestinationTooShort,
    /// The Initial itself cannot supply the header-protection sample.
    ShortSample,
}

impl fmt::Display for ClientInitialError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => out.write_str("truncated UDP datagram"),
            Self::DatagramTooSmall => {
                out.write_str("client Initial datagram is below the QUIC minimum")
            }
            Self::Packet(error) => fmt::Display::fmt(error, out),
            Self::NotInitial => out.write_str("first protected packet is not a client Initial"),
            Self::DestinationTooShort => {
                out.write_str("original client destination ID is below eight bytes")
            }
            Self::ShortSample => {
                out.write_str("client Initial cannot contain its header-protection sample")
            }
        }
    }
}

impl std::error::Error for ClientInitialError {}

/// A structurally admitted first Initial and its original datagram suffix.
/// No key has been opened and no peer address or identity has been validated.
#[derive(Debug)]
pub struct FirstClientInitial<'a, T> {
    /// The first protected packet, bounded in the original receive buffer.
    pub packet: V1LongPacketMut<'a>,
    /// Coalesced suffix, still in its original buffer and untouched.
    pub remaining: &'a mut [u8],
    /// The caller's projection of the borrowed Initial header.
    pub context: T,
}

/// Preflights the first client QUIC v1 Initial before any Retry.
/// Invoke only for new attempts, not for post-Retry or established routing.
/// The callback can inspect original IDs and any token, but token presence
/// does not validate the path and Initial keys do not authenticate the peer.
/// Run token, address and local admission policy before allocating a session.
/// The 1200-byte floor applies to the complete UDP payload; the protection
/// sample must be contained in the Initial packet itself.
pub fn split_first_client_initial<T>(
    datagram: &mut [u8],
    truncated: bool,
    inspect: impl FnOnce(V1PacketRef<'_>) -> T,
) -> Result<FirstClientInitial<'_, T>, ClientInitialError> {
    if truncated {
        return Err(ClientInitialError::Truncated);
    }
    if datagram.len() < V1_MIN_DATAGRAM_BYTES {
        return Err(ClientInitialError::DatagramTooSmall);
    }
    let (packet, remaining, context) = V1LongPacketMut::split_projected(datagram, |prefix| {
        if prefix.kind() != V1PacketKind::Initial {
            return Err(ClientInitialError::NotInitial);
        }
        if prefix.destination_id().len() < MIN_ORIGINAL_DCID {
            return Err(ClientInitialError::DestinationTooShort);
        }
        if prefix.wire().len() - prefix.protected_offset() < MIN_INITIAL_PROTECTED_BYTES {
            return Err(ClientInitialError::ShortSample);
        }
        Ok(inspect(prefix))
    })
    .map_err(ClientInitialError::Packet)?;
    Ok(FirstClientInitial {
        packet,
        remaining,
        context: context?,
    })
}

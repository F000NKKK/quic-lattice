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
    split_client_initial(datagram, truncated, MIN_ORIGINAL_DCID, inspect)
}

fn split_client_initial<T>(
    datagram: &mut [u8],
    truncated: bool,
    destination_minimum: usize,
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
        if prefix.destination_id().len() < destination_minimum {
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

#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
mod rustls {
    use super::*;
    use crate::packet::{OpenLongPacketError, OpenedLongPacket, RustlsPacketOpener};
    use tls_lattice::rustls::{
        crypto::CryptoProvider,
        quic::{Error, Keys, Side, v1_initial_keys},
    };

    /// Why the first server-side Initial could not be opened.
    #[derive(Debug)]
    pub enum OpenClientInitialError {
        /// UDP or packet framing failed before policy or key derivation.
        Framing(ClientInitialError),
        /// The configured provider cannot derive QUIC v1 Initial keys.
        Keys(Error),
        /// Packet protection did not verify.
        Packet(OpenLongPacketError<Error>),
    }

    impl fmt::Display for OpenClientInitialError {
        fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Framing(error) => fmt::Display::fmt(error, out),
                Self::Keys(error) => write!(out, "cannot derive server Initial keys: {error}"),
                Self::Packet(error) => fmt::Display::fmt(error, out),
            }
        }
    }

    impl std::error::Error for OpenClientInitialError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(match self {
                Self::Framing(error) => error,
                Self::Keys(error) => error,
                Self::Packet(error) => error,
            })
        }
    }

    /// A tag-verified first Initial, with both server-local key directions.
    /// No session or ACK state has been created and no address is validated.
    pub struct OpenedClientInitial<'a, T> {
        pub(super) packet: OpenedLongPacket<'a>,
        remaining: &'a mut [u8],
        keys: Keys,
        context: T,
    }

    impl<'a, T> OpenedClientInitial<'a, T> {
        pub(super) const fn context(&self) -> &T {
            &self.context
        }

        /// Returns the verified packet, original suffix, server-local keys
        /// (both directions) and policy context for a caller-owned driver.
        pub fn into_parts(self) -> (OpenedLongPacket<'a>, &'a mut [u8], Keys, T) {
            (self.packet, self.remaining, self.keys, self.context)
        }
    }

    /// Applies first-attempt policy, derives keys from the incoming original
    /// DCID and opens the packet in place without creating a TLS session.
    ///
    /// `Ok(None)` means the caller declined before key derivation or buffer
    /// mutation. IDs and token seen by policy are unauthenticated. Even after
    /// successful tag verification, Initial keys provide no peer identity or
    /// proof of address ownership. Create connection state only after any
    /// additional admission checks. Use established routing for retransmits
    /// of an admitted connection and separate handling for post-Retry packets.
    pub fn open_first_client_initial<'a, T>(
        datagram: &'a mut [u8],
        truncated: bool,
        provider: &CryptoProvider,
        admit: impl FnOnce(V1PacketRef<'_>) -> Option<T>,
    ) -> Result<Option<OpenedClientInitial<'a, T>>, OpenClientInitialError> {
        let initial = split_first_client_initial(datagram, truncated, |prefix| {
            admit(prefix)
                .map(|context| {
                    v1_initial_keys(provider, prefix.destination_id(), Side::Server)
                        .map(|keys| (keys, context))
                })
                .transpose()
        })
        .map_err(OpenClientInitialError::Framing)?;
        let Some((keys, context)) = initial.context.map_err(OpenClientInitialError::Keys)? else {
            return Ok(None);
        };
        open_admitted_initial(initial.packet, initial.remaining, keys, context).map(Some)
    }

    pub(super) fn open_admitted_initial<'a, T>(
        packet: V1LongPacketMut<'a>,
        remaining: &'a mut [u8],
        keys: Keys,
        context: T,
    ) -> Result<OpenedClientInitial<'a, T>, OpenClientInitialError> {
        let packet = packet
            .open(None, &RustlsPacketOpener(&keys.remote))
            .map_err(OpenClientInitialError::Packet)?;
        Ok(OpenedClientInitial {
            packet,
            remaining,
            keys,
            context,
        })
    }
}

#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
pub use rustls::{OpenClientInitialError, OpenedClientInitial, open_first_client_initial};
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
mod session;
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
mod socket_receive;
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
pub use session::{
    BufferedPendingInitialTls, LongTlsQueueProgress, PendingInitialTls, PendingInitialTlsError,
    PendingLongTlsOutput, PendingLongTlsOutputError, PendingLongTlsProbe, PendingLongTlsQueue,
    PendingLongTlsSend, StartInitialTlsError, StartedBufferedPendingInitialTls, StartedInitialTls,
    StartedPendingInitialTls,
};
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
pub use socket_receive::{
    HandshakeReceive, HandshakeTlsDatagram, HandshakeTlsDispatchError, InitialDriverWait,
    InitialTlsConfig, InitialTlsDatagram, InitialTlsDispatchError, PendingInitialTlsRoutes,
    PendingIssuedInitial, ReceivedHandshakeTls, ReceivedInitialTls, RecoveringHandshakeReceive,
};
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
mod admission;
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
pub use admission::{
    InitialAdmissionError, InitialDatagram, InitialHandshakeSlots, PendingInitial, RoutedInitial,
    RoutedInitialMut,
};
mod aliases;
pub use aliases::{
    InitialPath, InitialWait, OriginalInitialRoute, OriginalInitialRoutes,
    PromoteInitialRouteError, RegisterInitialRouteError, TakeInitialRouteError,
};

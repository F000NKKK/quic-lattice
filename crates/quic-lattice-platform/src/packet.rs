//! Seal and open QUIC v1 long and short packets with a selected crypto provider.
use core::fmt;
use quic_lattice_model::{
    AckAdmission, AckHistory, PacketNumber, PacketNumberError, PacketNumberWidth,
};
use quic_lattice_wire::{V1PacketError, V1PacketKind, V1PacketRef};

#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
mod crypto_receive;
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
pub use crypto_receive::{BufferedRustlsCryptoReceive, CryptoReceiveError, RustlsCryptoReceive};

mod ack_long;
pub use ack_long::{
    HandshakeAckError, InitialAckSender, LongAckPacketError, TrackedHandshakeAck, TrackedLongAck,
    seal_handshake_ack_v1_long, seal_initial_ack_v1_long,
};

mod crypto_flight;
pub use crypto_flight::{CryptoFlightAckError, CryptoSendFlight, RecoverableCryptoLong};

mod crypto_send;
pub use crypto_send::{
    CryptoLongPacketError, SealedCryptoLong, SentCryptoLong, TrackedCryptoLong,
    TrackedCryptoLongError, seal_crypto_v1_long, seal_tracked_crypto_v1_long,
};

pub(crate) mod short;
pub use short::{
    AckPacketError, OpenShortPacketError, OpenedShortPacket, OwnedPeerClose, OwnedShortAdmission,
    OwnedShortError, OwnedShortPacket, PeerReceiveProgress, ReceiveShortPacketError,
    ReceivedShortPacket, RetainedPeerReceive, RetainedPeerReceiveSlot, SealShortPacketError,
    SealedStream, ShortDispatch, ShortHeader, ShortPeerReceiveError, ShortStreamReceiveError,
    StreamChunk, StreamPacketError, TrackedAck, TrackedStream, open_v1_short, receive_v1_short,
    receive_v1_short_owned, seal_stream_v1_short, seal_tracked_ack_v1_short,
    seal_tracked_stream_v1_short, seal_v1_short_in_place,
};
mod seal;
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
pub use seal::RustlsPacketSealer;
pub use seal::{LongPacketSealing, SealLongPacketError, seal_v1_long};

/// Shared header and payload protection for one receive direction and packet space.
pub trait LongPacketProtection {
    /// An error from the cryptographic provider.
    type Error: std::error::Error + 'static;
    /// Length of the ciphertext sample used for header protection.
    fn sample_len(&self) -> usize;
    /// Removes header protection using four candidate packet-number bytes.
    /// The provider unmasks only as many bytes as the recovered header indicates.
    fn unprotect_header(
        &self,
        sample: &[u8],
        first: &mut u8,
        candidates: &mut [u8; 4],
    ) -> Result<(), Self::Error>;
    /// Checks the packet tag and exposes only the verified plaintext.
    fn open_payload<'b>(
        &self,
        number: PacketNumber,
        header: &[u8],
        protected_payload: &'b mut [u8],
    ) -> Result<&'b [u8], Self::Error>;
}

/// Decrypted contents of one long packet; never contains a following packet.
#[derive(Debug)]
pub struct OpenedLongPacket<'a> {
    kind: V1PacketKind,
    number: PacketNumber,
    header: &'a [u8],
    payload: &'a [u8],
}

impl<'a> OpenedLongPacket<'a> {
    /// The packet kind used when selecting the receive keys.
    pub const fn kind(&self) -> V1PacketKind {
        self.kind
    }
    /// Full packet number recovered in this space.
    pub const fn number(&self) -> PacketNumber {
        self.number
    }
    /// Header without protection, exactly the additional authenticated data.
    pub const fn header(&self) -> &'a [u8] {
        self.header
    }
    /// Packet plaintext without its authentication tag.
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Why a length-bounded v1 long packet could not be opened.
#[derive(Debug)]
pub enum OpenLongPacketError<E> {
    /// The incoming header cannot delimit a v1 protected packet.
    Header(V1PacketError),
    /// The ciphertext sample would run beyond this packet's boundary.
    ShortSample,
    /// The packet number cannot be reconstructed in this receive space.
    Number(PacketNumberError),
    /// Header protection or payload authentication failed.
    Protection(E),
    /// Reserved bits are nonzero after successful tag verification.
    ReservedBits,
}

impl<E: fmt::Display> fmt::Display for OpenLongPacketError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(error) => fmt::Display::fmt(error, out),
            Self::ShortSample => {
                out.write_str("QUIC packet is too short for the header-protection sample")
            }
            Self::Number(error) => fmt::Display::fmt(error, out),
            Self::Protection(error) => write!(out, "QUIC packet protection failed: {error}"),
            Self::ReservedBits => out.write_str("QUIC long header has nonzero reserved bits"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for OpenLongPacketError<E> {}

/// The first structurally bounded v1 long packet in an exclusive datagram.
#[derive(Debug)]
pub struct V1LongPacketMut<'a> {
    packet: &'a mut [u8],
    offset: usize,
    kind: V1PacketKind,
}

impl<'a> V1LongPacketMut<'a> {
    /// Splits the first packet from its untouched suffix without copying either.
    /// No bytes are authenticated here. Retry and short headers use other paths.
    /// After a structural error no trustworthy packet boundary is available.
    pub fn split(datagram: &'a mut [u8]) -> Result<(Self, &'a mut [u8]), V1PacketError> {
        let (packet, remaining, _) = Self::split_projected(datagram, |_| ())?;
        Ok((packet, remaining))
    }

    /// Splits one length-bounded packet and checks its cleartext destination ID.
    /// Use the same selected destination for every packet of a coalesced
    /// datagram. On mismatch no packet is delivered to the key or ACK stage,
    /// but the original, untouched suffix remains available.
    /// A matching ID is a routing hint, not authentication.
    pub fn split_for_destination(
        datagram: &'a mut [u8],
        expected: &[u8],
    ) -> Result<(Option<Self>, &'a mut [u8]), V1PacketError> {
        let (packet, remaining, matched) =
            Self::split_projected(datagram, |prefix| prefix.destination_id() == expected)?;
        Ok((matched.then_some(packet), remaining))
    }

    pub(crate) fn split_projected<R>(
        datagram: &'a mut [u8],
        project: impl FnOnce(V1PacketRef<'_>) -> R,
    ) -> Result<(Self, &'a mut [u8], R), V1PacketError> {
        let (prefix, _) = V1PacketRef::parse(datagram)?;
        let route = project(prefix);
        let (offset, kind, length) = (
            prefix.protected_offset(),
            prefix.kind(),
            prefix.wire().len(),
        );
        let (packet, remaining) = datagram.split_at_mut(length);
        Ok((
            Self {
                packet,
                offset,
                kind,
            },
            remaining,
            route,
        ))
    }

    /// The unprotected packet kind for selecting the receive keys and space.
    pub const fn kind(&self) -> V1PacketKind {
        self.kind
    }

    /// Verifies and opens only this packet in place. A failure may mutate its
    /// bytes, but the separately returned suffix cannot be touched.
    pub fn open<P: LongPacketProtection>(
        self,
        largest_verified: Option<PacketNumber>,
        protection: &P,
    ) -> Result<OpenedLongPacket<'a>, OpenLongPacketError<P::Error>> {
        let OpenedPayload {
            number,
            header,
            payload,
        } = open_protected(self.packet, self.offset, largest_verified, protection)?;
        if header[0] & 0x0c != 0 {
            return Err(OpenLongPacketError::ReservedBits);
        }
        Ok(OpenedLongPacket {
            kind: self.kind,
            number,
            header,
            payload,
        })
    }

    /// Opens and admits this packet in the caller's selected number space.
    /// Failed protection cannot change that history; Initial keys do not
    /// authenticate the peer's identity.
    pub fn receive<P: LongPacketProtection, const N: usize>(
        self,
        history: &mut AckHistory<N>,
        protection: &P,
    ) -> Result<ReceivedLongPacket<'a>, OpenLongPacketError<P::Error>> {
        let largest_verified = history
            .ranges()
            .first()
            .and_then(|range| PacketNumber::new(range.largest));
        let packet = self.open(largest_verified, protection)?;
        Ok(match history.record(packet.number()) {
            AckAdmission::New => ReceivedLongPacket::New(packet),
            AckAdmission::Duplicate => ReceivedLongPacket::Duplicate,
            AckAdmission::TooOld => ReceivedLongPacket::TooOld,
        })
    }
}

/// Removes header protection, reconstructs the packet number and verifies
/// the AEAD tag before returning plaintext and the untouched datagram suffix.
/// Pass keys and the largest verified number from the same packet space.
/// This does not update ACK state or authenticate the peer's identity.
/// To retain the suffix even on protection errors, use [`V1LongPacketMut::split`].
pub fn open_v1_long<'a, P: LongPacketProtection>(
    datagram: &'a mut [u8],
    largest_verified: Option<PacketNumber>,
    protection: &P,
) -> Result<(OpenedLongPacket<'a>, &'a mut [u8]), OpenLongPacketError<P::Error>> {
    let (packet, remaining) =
        V1LongPacketMut::split(datagram).map_err(OpenLongPacketError::Header)?;
    Ok((packet.open(largest_verified, protection)?, remaining))
}

struct OpenedPayload<'a> {
    number: PacketNumber,
    header: &'a [u8],
    payload: &'a [u8],
}

fn open_protected<'a, P: LongPacketProtection>(
    packet: &'a mut [u8],
    offset: usize,
    largest_verified: Option<PacketNumber>,
    protection: &P,
) -> Result<OpenedPayload<'a>, OpenLongPacketError<P::Error>> {
    // RFC 9001 §5.4.2 starts the sample after the largest possible number field.
    let sample_start = offset + 4;
    let (protected_header, ciphertext) = packet
        .split_at_mut_checked(sample_start)
        .ok_or(OpenLongPacketError::ShortSample)?;
    let sample = ciphertext
        .get(..protection.sample_len())
        .ok_or(OpenLongPacketError::ShortSample)?;
    let (first, rest) = protected_header
        .split_first_mut()
        .expect("validated v1 header contains at least one byte");
    let candidates: &mut [u8; 4] = (&mut rest[offset - 1..])
        .try_into()
        .expect("header was split at the end of the four-byte candidate field");
    protection
        .unprotect_header(sample, first, candidates)
        .map_err(OpenLongPacketError::Protection)?;
    let width = match *first & 0x03 {
        0 => PacketNumberWidth::One,
        1 => PacketNumberWidth::Two,
        2 => PacketNumberWidth::Three,
        _ => PacketNumberWidth::Four,
    };
    let (number, _) = PacketNumber::decode(candidates, width, largest_verified)
        .map_err(OpenLongPacketError::Number)?;
    let (header, protected_payload) = packet.split_at_mut(offset + width.bytes());
    let payload = protection
        .open_payload(number, header, protected_payload)
        .map_err(OpenLongPacketError::Protection)?;
    Ok(OpenedPayload {
        number,
        header,
        payload,
    })
}

/// Result of admitting a verified long packet into one packet-number space.
#[derive(Debug)]
pub enum ReceivedLongPacket<'a> {
    /// Newly received packet, whose plaintext may be delivered.
    New(OpenedLongPacket<'a>),
    /// The packet number was already delivered; no plaintext is exposed.
    Duplicate,
    /// The packet number is below the retained range history.
    TooOld,
}

/// Opens and admits one packet, exposing plaintext only for new packet numbers.
///
/// The caller chooses matching keys and history for the packet space and drops
/// transport-truncated datagrams before calling. The history is not changed by
/// failed packet protection; Initial protection alone does not establish identity.
pub fn receive_v1_long<'a, P: LongPacketProtection, const N: usize>(
    datagram: &'a mut [u8],
    history: &mut AckHistory<N>,
    protection: &P,
) -> Result<(ReceivedLongPacket<'a>, &'a mut [u8]), OpenLongPacketError<P::Error>> {
    let (packet, remaining) =
        V1LongPacketMut::split(datagram).map_err(OpenLongPacketError::Header)?;
    Ok((packet.receive(history, protection)?, remaining))
}

/// Adapter for remote-direction keys supplied by TLS Lattice.
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
pub struct RustlsPacketOpener<'a>(pub &'a tls_lattice::rustls::quic::DirectionalKeys);

#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
impl LongPacketProtection for RustlsPacketOpener<'_> {
    type Error = tls_lattice::rustls::quic::Error;

    fn sample_len(&self) -> usize {
        self.0.sample_len()
    }

    fn unprotect_header(
        &self,
        sample: &[u8],
        first: &mut u8,
        candidates: &mut [u8; 4],
    ) -> Result<(), Self::Error> {
        self.0.unprotect_header(sample, first, candidates)
    }

    fn open_payload<'b>(
        &self,
        number: PacketNumber,
        header: &[u8],
        protected_payload: &'b mut [u8],
    ) -> Result<&'b [u8], Self::Error> {
        self.0.open_payload(number, header, protected_payload)
    }
}

#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
impl LongPacketProtection for tls_lattice::rustls::quic::DirectionalKeys {
    type Error = tls_lattice::rustls::quic::Error;

    fn sample_len(&self) -> usize {
        self.header.sample_len()
    }

    fn unprotect_header(
        &self,
        sample: &[u8],
        first: &mut u8,
        candidates: &mut [u8; 4],
    ) -> Result<(), Self::Error> {
        self.header.decrypt_in_place(sample, first, candidates)
    }

    fn open_payload<'b>(
        &self,
        number: PacketNumber,
        header: &[u8],
        protected_payload: &'b mut [u8],
    ) -> Result<&'b [u8], Self::Error> {
        self.packet
            .decrypt_in_place(number.get(), header, protected_payload)
    }
}

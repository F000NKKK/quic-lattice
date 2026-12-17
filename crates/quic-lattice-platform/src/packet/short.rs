use core::fmt;
use quic_lattice_model::{AckAdmission, AckHistory, PacketNumber, PacketNumberWidth};
use quic_lattice_wire::{HeaderError, ShortHeaderRef, V1_MAX_CONNECTION_ID_LEN};

mod ack;
mod dispatch;
mod owned;
pub use owned::{
    RoutedShortAdmission, RoutedShortAdmissionMut, RoutedShortError, ShortReceiveContext,
    receive_routed_v1_short_owned, receive_routed_v1_short_owned_mut,
};
mod stream;
pub use dispatch::{
    OwnedPeerClose, PeerReceiveProgress, RetainedPeerReceive, RetainedPeerReceiveSlot,
    ShortDispatch, ShortPeerReceiveError, ShortStreamReceiveError,
};
pub use owned::{OwnedShortAdmission, OwnedShortError, OwnedShortPacket, receive_v1_short_owned};

pub use ack::{AckPacketError, TrackedAck, seal_tracked_ack_v1_short};

pub use stream::{
    SealedStream, StreamChunk, StreamPacketError, TrackedStream, seal_stream_v1_short,
    seal_tracked_stream_v1_short,
};

use super::{
    LongPacketProtection, LongPacketSealing, OpenLongPacketError, OpenedPayload,
    SealLongPacketError, open_protected,
    seal::{protect_in_place, protected_size},
};

/// Cleartext fields of one outgoing 1‑RTT short header (RFC 9000 §17.3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortHeader<'a> {
    destination: &'a [u8],
    width: PacketNumberWidth,
    key_phase: bool,
    spin: bool,
}

impl<'a> ShortHeader<'a> {
    /// Checks the destination CID. The connection supplies its negotiated value.
    pub fn new(
        destination: &'a [u8],
        width: PacketNumberWidth,
        key_phase: bool,
        spin: bool,
    ) -> Result<Self, HeaderError> {
        if destination.len() > V1_MAX_CONNECTION_ID_LEN {
            return Err(HeaderError::ConnectionIdTooLong);
        }
        Ok(Self {
            destination,
            width,
            key_phase,
            spin,
        })
    }

    /// Byte offset at which the caller writes the frame payload before sealing.
    pub const fn payload_offset(&self) -> usize {
        1 + self.destination.len() + self.width.bytes()
    }
}

/// A verified 1‑RTT packet borrowing the caller's datagram storage.
#[derive(Debug)]
pub struct OpenedShortPacket<'a> {
    number: PacketNumber,
    destination: &'a [u8],
    payload: &'a [u8],
    spin: bool,
    header_len: usize,
}

impl<'a> OpenedShortPacket<'a> {
    /// Full packet number in the Application Data space.
    pub const fn number(&self) -> PacketNumber {
        self.number
    }
    /// The destination CID; its length is supplied by the connection.
    pub const fn destination_id(&self) -> &'a [u8] {
        self.destination
    }
    /// Verified plaintext without its authentication tag.
    pub const fn payload(&self) -> &'a [u8] {
        self.payload
    }
    /// The latency spin bit; interpretation is the caller's responsibility.
    pub const fn spin(&self) -> bool {
        self.spin
    }
}

/// Why a v1 short-header packet could not be opened.
#[derive(Debug)]
pub enum OpenShortPacketError<E> {
    /// The datagram does not have the requested short header.
    Header(HeaderError),
    /// The shared header/payload protection operation failed.
    Protected(OpenLongPacketError<E>),
    /// Reserved bits are nonzero after verification.
    ReservedBits,
    /// The authenticated key phase does not match the caller-selected keys.
    KeyPhase,
}

impl<E: fmt::Display> fmt::Display for OpenShortPacketError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(error) => fmt::Display::fmt(error, out),
            Self::Protected(error) => fmt::Display::fmt(error, out),
            Self::ReservedBits => out.write_str("QUIC short header has nonzero reserved bits"),
            Self::KeyPhase => {
                out.write_str("QUIC short header key phase does not match the supplied keys")
            }
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for OpenShortPacketError<E> {}

/// Opens the trailing short packet using one selected 1‑RTT receive key set.
///
/// A short packet owns the rest of the datagram. The connection supplies CID
/// length and receive packet number context, and handles key updates, duplicate
/// detection and stateless resets separately. Do not retry on a mutated buffer.
pub fn open_v1_short<'a, P: LongPacketProtection>(
    datagram: &'a mut [u8],
    destination_len: usize,
    largest_verified: Option<PacketNumber>,
    expected_phase: bool,
    protection: &P,
) -> Result<OpenedShortPacket<'a>, OpenShortPacketError<P::Error>> {
    ShortHeaderRef::parse_v1(datagram, destination_len).map_err(OpenShortPacketError::Header)?;
    open_short_checked(
        datagram,
        destination_len,
        largest_verified,
        expected_phase,
        protection,
    )
}

fn open_short_checked<'a, P: LongPacketProtection>(
    datagram: &'a mut [u8],
    destination_len: usize,
    largest_verified: Option<PacketNumber>,
    expected_phase: bool,
    protection: &P,
) -> Result<OpenedShortPacket<'a>, OpenShortPacketError<P::Error>> {
    let offset = 1 + destination_len;
    let OpenedPayload {
        number,
        header,
        payload,
    } = open_protected(datagram, offset, largest_verified, protection)
        .map_err(OpenShortPacketError::Protected)?;
    if header[0] & 0x18 != 0 {
        return Err(OpenShortPacketError::ReservedBits);
    }
    if (header[0] & 0x04 != 0) != expected_phase {
        return Err(OpenShortPacketError::KeyPhase);
    }
    Ok(OpenedShortPacket {
        number,
        destination: &header[1..offset],
        payload,
        spin: header[0] & 0x20 != 0,
        header_len: header.len(),
    })
}

/// Admission of a protected packet in the connection's application space.
#[derive(Debug)]
pub enum ReceivedShortPacket<'a> {
    /// Authenticated new packet, whose plaintext may be processed once.
    New(OpenedShortPacket<'a>),
    /// Authenticated duplicate; no payload is exposed.
    Duplicate,
    /// Authenticated number below the retained history.
    TooOld,
}

/// Why the short packet could not be admitted.
#[derive(Debug)]
pub enum ReceiveShortPacketError<E> {
    /// Header, key phase or authenticated decryption failed.
    Open(OpenShortPacketError<E>),
    /// The unprotected destination ID belongs to another connection.
    Destination,
}

impl<E: fmt::Display> fmt::Display for ReceiveShortPacketError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(error) => fmt::Display::fmt(error, out),
            Self::Destination => out.write_str("QUIC packet is for a different connection"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for ReceiveShortPacketError<E> {}

/// Accepts one selected-key short packet from an already routed datagram.
///
/// The caller checks source/path and UDP truncation and handles key updates
/// and stateless resets separately. A mismatched CID is rejected before
/// decryption. Failed authentication and key-phase checks leave ACK history
/// unchanged. Authenticate and admit only once, then apply frames to the
/// connection's stream, credit and recovery state.
pub fn receive_v1_short<'a, P: LongPacketProtection, const N: usize>(
    datagram: &'a mut [u8],
    destination: &[u8],
    history: &mut AckHistory<N>,
    expected_phase: bool,
    protection: &P,
) -> Result<ReceivedShortPacket<'a>, ReceiveShortPacketError<P::Error>> {
    let packet = verify_v1_short(datagram, destination, history, expected_phase, protection)?;
    Ok(match history.record(packet.number()) {
        AckAdmission::New => ReceivedShortPacket::New(packet),
        AckAdmission::Duplicate => ReceivedShortPacket::Duplicate,
        AckAdmission::TooOld => ReceivedShortPacket::TooOld,
    })
}

fn verify_v1_short<'a, P: LongPacketProtection, const N: usize>(
    datagram: &'a mut [u8],
    destination: &[u8],
    history: &AckHistory<N>,
    expected_phase: bool,
    protection: &P,
) -> Result<OpenedShortPacket<'a>, ReceiveShortPacketError<P::Error>> {
    let header = ShortHeaderRef::parse_v1(datagram, destination.len())
        .map_err(|error| ReceiveShortPacketError::Open(OpenShortPacketError::Header(error)))?;
    if header.destination_id() != destination {
        return Err(ReceiveShortPacketError::Destination);
    }
    verify_routed_v1_short(
        datagram,
        destination.len(),
        history,
        expected_phase,
        protection,
    )
}

fn verify_routed_v1_short<'a, P: LongPacketProtection, const N: usize>(
    datagram: &'a mut [u8],
    destination_len: usize,
    history: &AckHistory<N>,
    expected_phase: bool,
    protection: &P,
) -> Result<OpenedShortPacket<'a>, ReceiveShortPacketError<P::Error>> {
    let largest = history
        .ranges()
        .first()
        .and_then(|range| PacketNumber::new(range.largest));
    open_short_checked(
        datagram,
        destination_len,
        largest,
        expected_phase,
        protection,
    )
    .map_err(ReceiveShortPacketError::Open)
}

/// Shared output/protection errors for short packets.
pub type SealShortPacketError<E> = SealLongPacketError<E>;

/// Seals one short packet in the caller's buffer without moving its payload.
///
/// Fill `payload_len` bytes starting at `header.payload_offset()` first,
/// leaving room after them for the authentication tag. Only the returned
/// packet length is sent. The caller chooses a unique number, its width,
/// current key phase and any required padding. On provider error, discard
/// the packet and do not reuse its number with the same keys.
pub fn seal_v1_short_in_place<P: LongPacketSealing>(
    header: &ShortHeader<'_>,
    number: PacketNumber,
    payload_len: usize,
    output: &mut [u8],
    protection: &P,
) -> Result<usize, SealShortPacketError<P::Error>> {
    let protected = protected_size(header.width, payload_len, protection)?;
    let offset = 1 + header.destination.len();
    let len = offset
        .checked_add(protected)
        .ok_or(SealLongPacketError::ShortOutput)?;
    let packet = output
        .get_mut(..len)
        .ok_or(SealLongPacketError::ShortOutput)?;
    packet[0] = 0x40
        | (u8::from(header.spin) << 5)
        | (u8::from(header.key_phase) << 2)
        | (header.width.bytes() as u8 - 1);
    packet[1..offset].copy_from_slice(header.destination);
    protect_in_place(
        packet,
        offset,
        number,
        header.width,
        payload_len,
        protection,
    )?;
    Ok(len)
}

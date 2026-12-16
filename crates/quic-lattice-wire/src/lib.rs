//! QUIC invariant headers and selected v1 frames.
//!
//! These are structural views of datagram headers and v1 packet boundaries, not
//! authentication. Protected bits, cryptographic verification and non-v1
//! packet boundaries are not parsed.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::fmt;
mod crypto_encode;
pub use crypto_encode::{CryptoEncodeError, crypto_encoded_len, encode_crypto};
mod ack_encode;
pub use ack_encode::{AckEncodeError, AckFrameEncoder, ack_encoded_len, encode_ack};
mod stream_control;
pub use stream_control::{StreamControl, StreamControlEncodeError};
mod stream_encode;
pub use stream_encode::{StreamEncodeError, StreamFrameEncoder};
mod flow_credit;
pub use flow_credit::{CreditEncodeError, FlowCredit};
mod ack_timing;
pub use ack_timing::{AckTimingError, decode_ack_timing};
mod idle_timeout;
pub use idle_timeout::{IdleTimeoutError, decode_max_idle_timeout};
mod connection_id_frame;
pub use connection_id_frame::{ConnectionIdEncodeError, ConnectionIdFrame, NewConnectionId};
mod path_probe;
pub use path_probe::{PathProbe, PathProbeEncodeError};
mod connection_close;
pub use connection_close::{CloseEncodeError, CloseKind, ConnectionCloseRef};
mod transport_parameters;
pub use transport_parameters::{TransportParameter, TransportParameterError, TransportParameters};
mod initial_credit;
pub use initial_credit::{InitialCreditError, decode_initial_credit};
mod frame_ack;
pub use frame_ack::{AckEcn, AckFrameRef};
pub use quic_lattice_model::AckRange;
mod v1_packet;
pub use v1_packet::{V1LongPrefix, V1PacketError, V1PacketKind, V1PacketRef, V1PrefixWriteError};
mod frame;
pub use frame::{FrameError, FrameRef};

/// The Version Negotiation sentinel, not a negotiable QUIC version.
pub const VERSION_NEGOTIATION: u32 = 0;
/// QUIC version 1.
pub const VERSION_1: u32 = 1;
/// QUIC v1's limit for connection IDs (RFC 9000 §§5.1, 17.2).
pub const V1_MAX_CONNECTION_ID_LEN: usize = 20;

/// An invariant prefix or version-list validation failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    /// The buffer ended before the complete invariant prefix.
    Truncated,
    /// The first byte identifies the short-header form.
    NotLongHeader,
    /// The first byte identifies the long-header form.
    NotShortHeader,
    /// A v1 connection identifier exceeds the v1 length bound.
    ConnectionIdTooLong,
    /// A method requiring v1 was given a different wire version.
    NotVersion1,
    /// A method requiring Version Negotiation was given a nonzero version.
    NotVersionNegotiation,
    /// A version list is empty or ends inside a 32-bit value.
    InvalidVersionList,
}

impl fmt::Display for HeaderError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Truncated => "truncated QUIC header",
            Self::NotLongHeader => "not a QUIC long header",
            Self::NotShortHeader => "not a QUIC short header",
            Self::ConnectionIdTooLong => "QUIC v1 connection ID exceeds 20 bytes",
            Self::NotVersion1 => "not a QUIC v1 long header",
            Self::NotVersionNegotiation => "not a QUIC Version Negotiation long header",
            Self::InvalidVersionList => "invalid QUIC Version Negotiation list length",
        })
    }
}

impl std::error::Error for HeaderError {}

/// A borrowed view of the invariant prefix of a QUIC long header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LongHeaderRef<'a> {
    version: u32,
    destination: &'a [u8],
    source: &'a [u8],
    remainder: &'a [u8],
}

impl<'a> LongHeaderRef<'a> {
    /// Parses only the invariant fields. Unknown versions and zero-length IDs
    /// are accepted; the opaque trailer can contain protected data or more packets.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, HeaderError> {
        let (&first, _) = bytes.split_first().ok_or(HeaderError::Truncated)?;
        if first & 0x80 == 0 {
            return Err(HeaderError::NotLongHeader);
        }
        let version = u32::from_be_bytes(
            bytes
                .get(1..5)
                .and_then(|field| field.try_into().ok())
                .ok_or(HeaderError::Truncated)?,
        );
        let (destination, rest) = connection_id(bytes.get(5..).ok_or(HeaderError::Truncated)?)?;
        let (source, remainder) = connection_id(rest)?;
        Ok(Self {
            version,
            destination,
            source,
            remainder,
        })
    }

    /// The wire version, including 0 for Version Negotiation.
    pub const fn version(self) -> u32 {
        self.version
    }
    /// The opaque destination connection identifier.
    pub const fn destination_id(self) -> &'a [u8] {
        self.destination
    }
    /// The opaque source connection identifier.
    pub const fn source_id(self) -> &'a [u8] {
        self.source
    }
    /// Everything after the invariant prefix; not necessarily one packet's payload.
    pub const fn remainder(self) -> &'a [u8] {
        self.remainder
    }

    /// Checks the v1 connection-ID bound, without parsing v1-specific header bits.
    pub fn validate_v1_ids(self) -> Result<Self, HeaderError> {
        if self.version != VERSION_1 {
            return Err(HeaderError::NotVersion1);
        }
        if self.destination.len() > V1_MAX_CONNECTION_ID_LEN
            || self.source.len() > V1_MAX_CONNECTION_ID_LEN
        {
            return Err(HeaderError::ConnectionIdTooLong);
        }
        Ok(self)
    }

    /// Reads the version list of a Version Negotiation datagram. The list is
    /// unauthenticated; the caller must not trust it or change version solely
    /// because the structure parsed successfully. Unknown values are preserved.
    pub fn offered_versions(self) -> Result<impl ExactSizeIterator<Item = u32> + 'a, HeaderError> {
        if self.version != VERSION_NEGOTIATION {
            return Err(HeaderError::NotVersionNegotiation);
        }
        let (versions, tail) = self.remainder.as_chunks::<4>();
        if versions.is_empty() || !tail.is_empty() {
            return Err(HeaderError::InvalidVersionList);
        }
        Ok(versions.iter().copied().map(u32::from_be_bytes))
    }
}

/// A borrowed view of the invariant prefix of a QUIC short header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShortHeaderRef<'a> {
    destination: &'a [u8],
    remainder: &'a [u8],
}

impl<'a> ShortHeaderRef<'a> {
    /// Reads only the form bit and the destination connection ID. Its length
    /// must come from local connection context, not from untrusted wire bytes.
    /// No version or packet-number interpretation is performed.
    pub fn parse(bytes: &'a [u8], destination_len: usize) -> Result<Self, HeaderError> {
        let (&first, tail) = bytes.split_first().ok_or(HeaderError::Truncated)?;
        if first & 0x80 != 0 {
            return Err(HeaderError::NotShortHeader);
        }
        let (destination, remainder) = tail
            .split_at_checked(destination_len)
            .ok_or(HeaderError::Truncated)?;
        Ok(Self {
            destination,
            remainder,
        })
    }

    /// Uses the v1 length bound when the caller already knows this is v1.
    /// This does not validate any other version-specific field or authenticate
    /// the packet.
    pub fn parse_v1(bytes: &'a [u8], destination_len: usize) -> Result<Self, HeaderError> {
        if destination_len > V1_MAX_CONNECTION_ID_LEN {
            return Err(HeaderError::ConnectionIdTooLong);
        }
        Self::parse(bytes, destination_len)
    }

    /// The opaque destination connection identifier.
    pub const fn destination_id(self) -> &'a [u8] {
        self.destination
    }

    /// Uninterpreted bytes after the destination connection identifier.
    pub const fn remainder(self) -> &'a [u8] {
        self.remainder
    }
}

fn connection_id(bytes: &[u8]) -> Result<(&[u8], &[u8]), HeaderError> {
    let (&length, tail) = bytes.split_first().ok_or(HeaderError::Truncated)?;
    tail.split_at_checked(usize::from(length))
        .ok_or(HeaderError::Truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn short_header_uses_context_length_and_borrows_both_fields() {
        let bytes = [0x00, 0x93, 0x01, 0x70, 0xa2];
        for length in 0..3 {
            assert_eq!(
                ShortHeaderRef::parse(&bytes[..length], 2),
                Err(HeaderError::Truncated)
            );
        }
        let short = ShortHeaderRef::parse_v1(&bytes, 2).unwrap();
        assert_eq!(short.destination_id(), &bytes[1..3]);
        assert_eq!(short.destination_id().as_ptr(), bytes[1..].as_ptr());
        assert_eq!(short.remainder(), &bytes[3..]);
        assert_eq!(short.remainder().as_ptr(), bytes[3..].as_ptr());
        assert_eq!(
            ShortHeaderRef::parse(&bytes, 0).unwrap().remainder(),
            &bytes[1..]
        );
        assert_eq!(
            ShortHeaderRef::parse(&bytes, usize::MAX),
            Err(HeaderError::Truncated)
        );
        assert_eq!(
            ShortHeaderRef::parse(&[0x80, 1, 2], 2),
            Err(HeaderError::NotShortHeader)
        );
    }

    #[test]
    fn short_header_limit_is_version_specific() {
        let bytes = [0x40; 301];
        assert_eq!(
            ShortHeaderRef::parse(&bytes, 300)
                .unwrap()
                .destination_id()
                .len(),
            300
        );
        assert!(ShortHeaderRef::parse_v1(&bytes, 20).is_ok());
        assert_eq!(
            ShortHeaderRef::parse_v1(&bytes, 21),
            Err(HeaderError::ConnectionIdTooLong)
        );
    }

    #[test]
    fn checks_each_boundary_and_keeps_protected_and_coalesced_bytes_opaque() {
        let bytes = [
            0xc0, 0, 0, 0, 1, 3, 0x91, 0x92, 0x93, 2, 0x81, 0x82, 0xd1, 0xd2, 0xd3,
        ];
        for length in 0..12 {
            assert_eq!(
                LongHeaderRef::parse(&bytes[..length]),
                Err(HeaderError::Truncated),
                "{length}"
            );
        }
        let header = LongHeaderRef::parse(&bytes)
            .unwrap()
            .validate_v1_ids()
            .unwrap();
        assert_eq!(header.version(), VERSION_1);
        assert_eq!(header.destination_id(), &bytes[6..9]);
        assert_eq!(header.destination_id().as_ptr(), bytes[6..].as_ptr());
        assert_eq!(header.source_id(), &bytes[10..12]);
        assert_eq!(header.remainder(), &bytes[12..]);
        assert_eq!(header.remainder().as_ptr(), bytes[12..].as_ptr());
        assert!(matches!(
            header.offered_versions(),
            Err(HeaderError::NotVersionNegotiation)
        ));
        let mut short = bytes;
        short[0] = 0x40;
        assert_eq!(
            LongHeaderRef::parse(&short),
            Err(HeaderError::NotLongHeader)
        );
    }

    #[test]
    fn unknown_versions_preserve_maximum_ids_but_v1_enforces_its_limit() {
        let mut bytes = vec![0x80, 0, 0, 0, 99, 255];
        bytes.extend([0x41; 255]);
        bytes.push(255);
        bytes.extend([0x42; 255]);
        let header = LongHeaderRef::parse(&bytes).unwrap();
        assert_eq!(header.destination_id(), &[0x41; 255]);
        assert_eq!(header.source_id(), &[0x42; 255]);
        assert!(header.remainder().is_empty());
        assert_eq!(header.validate_v1_ids(), Err(HeaderError::NotVersion1));
        bytes[4] = 1;
        assert_eq!(
            LongHeaderRef::parse(&bytes).unwrap().validate_v1_ids(),
            Err(HeaderError::ConnectionIdTooLong)
        );
    }

    #[test]
    fn parses_complete_version_lists_without_assuming_the_fixed_bit_or_version() {
        let mut bytes = vec![0x80, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            LongHeaderRef::parse(&bytes).unwrap().offered_versions(),
            Err(HeaderError::InvalidVersionList)
        ));
        bytes.extend([0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf]);
        let header = LongHeaderRef::parse(&bytes).unwrap();
        assert!(header.destination_id().is_empty());
        assert!(header.source_id().is_empty());
        assert_eq!(
            header.offered_versions().unwrap().collect::<Vec<_>>(),
            [1, 0x6b3343cf]
        );
        bytes.push(0xff);
        assert!(matches!(
            LongHeaderRef::parse(&bytes).unwrap().offered_versions(),
            Err(HeaderError::InvalidVersionList)
        ));
    }
}

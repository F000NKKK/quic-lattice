use core::fmt;
use quic_lattice_model::{PacketNumberWidth, VarInt};

use crate::{HeaderError, LongHeaderRef, V1_MAX_CONNECTION_ID_LEN, VERSION_1};

/// QUIC v1 long packet types with a self-contained Length field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V1PacketKind {
    /// Initial packet, with a token length and optional token.
    Initial,
    /// Early application data.
    ZeroRtt,
    /// Handshake packet.
    Handshake,
}

/// Checked, borrowed fields of an outgoing QUIC v1 long packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V1LongPrefix<'a> {
    kind: V1PacketKind,
    destination: &'a [u8],
    source: &'a [u8],
    token: &'a [u8],
}

impl<'a> V1LongPrefix<'a> {
    /// Validates connection IDs and the presence of a token only in Initial packets.
    pub fn new(
        kind: V1PacketKind,
        destination: &'a [u8],
        source: &'a [u8],
        token: &'a [u8],
    ) -> Result<Self, V1PrefixWriteError> {
        if destination.len() > V1_MAX_CONNECTION_ID_LEN || source.len() > V1_MAX_CONNECTION_ID_LEN {
            return Err(V1PrefixWriteError::ConnectionIdTooLong);
        }
        if kind != V1PacketKind::Initial && !token.is_empty() {
            return Err(V1PrefixWriteError::UnexpectedToken);
        }
        Ok(Self {
            kind,
            destination,
            source,
            token,
        })
    }

    /// The packet kind, independent of packet-number width or protection.
    pub const fn kind(&self) -> V1PacketKind {
        self.kind
    }

    /// Measures the cleartext prefix before the packet number. The protected
    /// size includes the number, ciphertext, and tag, as in RFC 9000 §17.2.
    pub fn encoded_len(
        &self,
        width: PacketNumberWidth,
        protected_size: usize,
    ) -> Result<usize, V1PrefixWriteError> {
        self.layout(width, protected_size).map(|layout| layout.0)
    }

    /// Writes the prefix with the supplied packet-number width, before
    /// header protection is applied. Does not write any of the protected
    /// part. The returned suffix (and all output on error) is unchanged.
    pub fn write<'b>(
        &self,
        width: PacketNumberWidth,
        protected_size: usize,
        output: &'b mut [u8],
    ) -> Result<&'b mut [u8], V1PrefixWriteError> {
        let (size, length, token_size) = self.layout(width, protected_size)?;
        let (header, remaining) = output
            .split_at_mut_checked(size)
            .ok_or(V1PrefixWriteError::ShortOutput)?;
        let kind = match self.kind {
            V1PacketKind::Initial => 0,
            V1PacketKind::ZeroRtt => 1,
            V1PacketKind::Handshake => 2,
        };
        header[0] = 0xc0 | (kind << 4) | (width.bytes() as u8 - 1);
        header[1..5].copy_from_slice(&VERSION_1.to_be_bytes());
        let mut tail = &mut header[5..];
        for id in [self.destination, self.source] {
            tail[0] = id.len() as u8;
            let (field, rest) = tail[1..].split_at_mut(id.len());
            field.copy_from_slice(id);
            tail = rest;
        }
        if let Some(size) = token_size {
            tail = size.encode(tail).expect("token length was preflighted");
            let (field, rest) = tail.split_at_mut(self.token.len());
            field.copy_from_slice(self.token);
            tail = rest;
        }
        length.encode(tail).expect("packet length was preflighted");
        Ok(remaining)
    }

    fn layout(
        &self,
        width: PacketNumberWidth,
        protected_size: usize,
    ) -> Result<(usize, VarInt, Option<VarInt>), V1PrefixWriteError> {
        fn length(size: usize) -> Result<VarInt, V1PrefixWriteError> {
            u64::try_from(size)
                .ok()
                .and_then(VarInt::new)
                .ok_or(V1PrefixWriteError::Length)
        }

        if protected_size < width.bytes() {
            return Err(V1PrefixWriteError::Length);
        }
        let length_field = length(protected_size)?;
        let mut size =
            7 + self.destination.len() + self.source.len() + length_field.minimum_width().bytes();
        let token = if self.kind == V1PacketKind::Initial {
            let token_len = length(self.token.len())?;
            size = size
                .checked_add(self.token.len())
                .and_then(|n| n.checked_add(token_len.minimum_width().bytes()))
                .ok_or(V1PrefixWriteError::Length)?;
            Some(token_len)
        } else {
            None
        };
        Ok((size, length_field, token))
    }
}

/// A failure encoding an unprotected v1 long prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V1PrefixWriteError {
    /// Either identifier exceeds the QUIC v1 CID length limit.
    ConnectionIdTooLong,
    /// Only Initial packets may carry an Initial token.
    UnexpectedToken,
    /// The length is outside the QUIC range or cannot hold the number.
    Length,
    /// The output slice cannot contain the prefix.
    ShortOutput,
}

impl fmt::Display for V1PrefixWriteError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::ConnectionIdTooLong => "QUIC v1 connection ID exceeds 20 bytes",
            Self::UnexpectedToken => "only a QUIC Initial can contain an Initial token",
            Self::Length => "invalid QUIC v1 protected packet length",
            Self::ShortOutput => "insufficient output space for QUIC v1 header",
        })
    }
}

impl std::error::Error for V1PrefixWriteError {}

/// A length-bounded QUIC v1 long packet borrowed from a UDP datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V1PacketRef<'a> {
    kind: V1PacketKind,
    destination: &'a [u8],
    source: &'a [u8],
    token: Option<&'a [u8]>,
    wire: &'a [u8],
    protected_offset: usize,
}

impl<'a> V1PacketRef<'a> {
    /// Splits one Initial, 0-RTT or Handshake packet, leaving all later
    /// datagram bytes untouched. See RFC 9000 §§12.2 and 17.2.
    ///
    /// Inspects only structural fields, not protected bits, keys, or payloads.
    /// The caller must enforce connection and cryptographic validity. Retry
    /// and short packets do not have this Length field; use their own paths.
    pub fn parse(datagram: &'a [u8]) -> Result<(Self, &'a [u8]), V1PacketError> {
        let header = LongHeaderRef::parse(datagram)?.validate_v1_ids()?;
        let kind = match (datagram[0] >> 4) & 3 {
            0 => V1PacketKind::Initial,
            1 => V1PacketKind::ZeroRtt,
            2 => V1PacketKind::Handshake,
            _ => return Err(V1PacketError::Retry),
        };
        let mut fields = header.remainder();
        let token = if kind == V1PacketKind::Initial {
            let (len, rest) = decode_length(fields)?;
            let (token, rest) = take(rest, len)?;
            fields = rest;
            Some(token)
        } else {
            None
        };
        let (len, rest) = decode_length(fields)?;
        if len == 0 {
            return Err(V1PacketError::EmptyProtectedPart);
        }
        let protected_offset = datagram.len() - rest.len();
        let (_, remaining) = take(rest, len)?;
        Ok((
            Self {
                kind,
                destination: header.destination_id(),
                source: header.source_id(),
                token,
                wire: &datagram[..datagram.len() - remaining.len()],
                protected_offset,
            },
            remaining,
        ))
    }

    /// The v1 packet type from the unprotected portion of the header.
    pub const fn kind(self) -> V1PacketKind {
        self.kind
    }
    /// The destination connection ID.
    pub const fn destination_id(self) -> &'a [u8] {
        self.destination
    }
    /// The source connection ID.
    pub const fn source_id(self) -> &'a [u8] {
        self.source
    }
    /// The Initial token, possibly empty; absent for every other packet type.
    pub const fn initial_token(self) -> Option<&'a [u8]> {
        self.token
    }
    /// Exactly this packet as received, including its protected fields.
    pub const fn wire(self) -> &'a [u8] {
        self.wire
    }
    /// Byte offset of the protected packet number within `wire()`.
    pub const fn protected_offset(self) -> usize {
        self.protected_offset
    }
}

fn decode_length(fields: &[u8]) -> Result<(u64, &[u8]), HeaderError> {
    VarInt::decode(fields)
        .map(|(value, _, rest)| (value.get(), rest))
        .map_err(|_| HeaderError::Truncated)
}

fn take(fields: &[u8], length: u64) -> Result<(&[u8], &[u8]), HeaderError> {
    let count = usize::try_from(length).map_err(|_| HeaderError::Truncated)?;
    fields.split_at_checked(count).ok_or(HeaderError::Truncated)
}

/// A structural failure when delimiting a length-bounded v1 long packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum V1PacketError {
    /// Header, token or length fields are incomplete or not applicable to v1.
    Header(HeaderError),
    /// Retry has no packet Length field and cannot be delimited this way.
    Retry,
    /// The Length leaves no byte for the protected packet number.
    EmptyProtectedPart,
}

impl From<HeaderError> for V1PacketError {
    fn from(error: HeaderError) -> Self {
        Self::Header(error)
    }
}

impl fmt::Display for V1PacketError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(error) => fmt::Display::fmt(error, out),
            Self::Retry => out.write_str("QUIC Retry has no packet Length field"),
            Self::EmptyProtectedPart => {
                out.write_str("QUIC packet is missing its protected packet number")
            }
        }
    }
}

impl std::error::Error for V1PacketError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Header(error) => Some(error),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_rfc9001_server_initial_at_the_published_length() {
        // RFC 9001 Appendix A.3: protected Server Initial, followed by a short header suffix.
        let mut bytes = vec![
            0xcf, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62,
            0xb5, 0x00, 0x40, 0x75, 0xc0, 0xd9, 0x5a, 0x48, 0x2c, 0xd0, 0x99, 0x1c, 0xd2, 0x5b,
            0x0a, 0xac, 0x40, 0x6a, 0x58, 0x16, 0xb6, 0x39, 0x41, 0x00, 0xf3, 0x7a, 0x1c, 0x69,
            0x79, 0x75, 0x54, 0x78, 0x0b, 0xb3, 0x8c, 0xc5, 0xa9, 0x9f, 0x5e, 0xde, 0x4c, 0xf7,
            0x3c, 0x3e, 0xc2, 0x49, 0x3a, 0x18, 0x39, 0xb3, 0xdb, 0xcb, 0xa3, 0xf6, 0xea, 0x46,
            0xc5, 0xb7, 0x68, 0x4d, 0xf3, 0x54, 0x8e, 0x7d, 0xde, 0xb9, 0xc3, 0xbf, 0x9c, 0x73,
            0xcc, 0x3f, 0x3b, 0xde, 0xd7, 0x4b, 0x56, 0x2b, 0xfb, 0x19, 0xfb, 0x84, 0x02, 0x2f,
            0x8e, 0xf4, 0xcd, 0xd9, 0x37, 0x95, 0xd7, 0x7d, 0x06, 0xed, 0xbb, 0x7a, 0xaf, 0x2f,
            0x58, 0x89, 0x18, 0x50, 0xab, 0xbd, 0xca, 0x3d, 0x20, 0x39, 0x8c, 0x27, 0x64, 0x56,
            0xcb, 0xc4, 0x21, 0x58, 0x40, 0x7d, 0xd0, 0x74, 0xee,
        ];
        let length = bytes.len();
        assert_eq!(length, 135);
        bytes.extend([0x40, 0xab]);
        let (packet, tail) = V1PacketRef::parse(&bytes).unwrap();
        assert_eq!(packet.kind(), V1PacketKind::Initial);
        assert!(packet.destination_id().is_empty());
        assert_eq!(
            packet.source_id(),
            [0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5]
        );
        assert_eq!(packet.initial_token(), Some(&[][..]));
        assert_eq!(packet.protected_offset(), 18);
        assert_eq!(packet.wire(), &bytes[..length]);
        assert_eq!(tail, &[0x40, 0xab]);
    }

    #[test]
    fn splits_coalesced_initial_and_handshake_without_touching_protected_bits() {
        let bytes = [
            0xcf, 0, 0, 0, 1, 1, 0x11, 1, 0x22, 0x40, 2, 0xa0, 0xa1, 0x40, 3, 0xf0, 0xf1, 0xf2,
            0xeb, 0, 0, 0, 1, 1, 0x11, 0, 2, 0xf3, 0xf4, 0x57, 0x11, 0xf5,
        ];
        let (initial, tail) = V1PacketRef::parse(&bytes).unwrap();
        assert_eq!(initial.kind(), V1PacketKind::Initial);
        assert_eq!(initial.destination_id(), [0x11]);
        assert_eq!(initial.source_id(), [0x22]);
        assert_eq!(initial.initial_token(), Some(&bytes[11..13]));
        assert_eq!(initial.protected_offset(), 15);
        assert_eq!(initial.wire(), &bytes[..18]);
        assert_eq!(initial.wire().as_ptr(), bytes.as_ptr());
        let (handshake, tail) = V1PacketRef::parse(tail).unwrap();
        assert_eq!(handshake.kind(), V1PacketKind::Handshake);
        assert_eq!(handshake.initial_token(), None);
        assert_eq!(handshake.protected_offset(), 9);
        assert_eq!(handshake.wire(), &bytes[18..29]);
        assert_eq!(tail, &bytes[29..]);
        assert_eq!(
            V1PacketRef::parse(tail),
            Err(V1PacketError::Header(HeaderError::NotLongHeader))
        );
    }

    #[test]
    fn zero_rtt_does_not_consume_a_token_or_suffix() {
        let bytes = [0xdf, 0, 0, 0, 1, 0, 0, 1, 0xfe, 0xfb];
        let (packet, tail) = V1PacketRef::parse(&bytes).unwrap();
        assert_eq!(packet.kind(), V1PacketKind::ZeroRtt);
        assert_eq!(packet.initial_token(), None);
        assert_eq!(packet.protected_offset(), 8);
        assert_eq!(&packet.wire()[packet.protected_offset()..], [0xfe]);
        assert_eq!(tail, [0xfb]);
    }

    #[test]
    fn rejects_truncated_and_unbounded_forms_without_guessing_boundaries() {
        let bytes = [0xc0, 0, 0, 0, 1, 0, 0, 1, 0xa0, 2, 0xa1, 0xa2];
        for i in 0..bytes.len() {
            assert_eq!(
                V1PacketRef::parse(&bytes[..i]),
                Err(V1PacketError::Header(HeaderError::Truncated))
            );
        }
        let mut retry = bytes;
        retry[0] = 0xff;
        assert_eq!(V1PacketRef::parse(&retry), Err(V1PacketError::Retry));
        let mut other_version = bytes;
        other_version[4] = 2;
        assert_eq!(
            V1PacketRef::parse(&other_version),
            Err(V1PacketError::Header(HeaderError::NotVersion1))
        );
        let mut oversized_id = vec![0xe0, 0, 0, 0, 1, 21];
        oversized_id.extend([0; 22]);
        assert_eq!(
            V1PacketRef::parse(&oversized_id),
            Err(V1PacketError::Header(HeaderError::ConnectionIdTooLong))
        );
        for kind in [0xc0, 0xe0] {
            let mut enormous = vec![kind, 0, 0, 0, 1, 0, 0];
            enormous.extend([0xff; 8]); // Largest valid QUIC integer, no bytes follow.
            assert_eq!(
                V1PacketRef::parse(&enormous),
                Err(V1PacketError::Header(HeaderError::Truncated))
            );
        }
        let empty_protected = [0xe0, 0, 0, 0, 1, 0, 0, 0];
        assert_eq!(
            V1PacketRef::parse(&empty_protected),
            Err(V1PacketError::EmptyProtectedPart)
        );
    }
}

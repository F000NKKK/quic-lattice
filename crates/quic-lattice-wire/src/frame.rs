use core::fmt;
use quic_lattice_model::VarInt;

/// Selected frame variants of QUIC v1 (RFC 9000 §19).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRef<'a> {
    /// One or more consecutive PADDING bytes.
    Padding {
        /// Number of bytes consumed by the group.
        count: usize,
    },
    /// A PING frame.
    Ping,
    /// Handshake bytes at an offset within an encryption level.
    Crypto {
        /// Offset within that level's cryptographic byte stream.
        offset: VarInt,
        /// Borrowed handshake bytes.
        data: &'a [u8],
    },
    /// The server's handshake confirmation marker.
    HandshakeDone,
}

impl<'a> FrameRef<'a> {
    /// Parses one frame or one group of adjacent PADDING bytes and returns
    /// the remaining bytes. This does not authenticate data or enforce which
    /// frames may appear in a packet type or be sent by a specific endpoint.
    /// Unknown frame types cannot safely be skipped by this decoder.
    pub fn parse(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), FrameError> {
        let (kind, width, rest) = VarInt::decode(bytes).map_err(|_| FrameError::Truncated)?;
        if kind.minimum_width() != width {
            return Err(FrameError::NonMinimalType);
        }
        let (frame, remaining) = match kind.get() {
            0 => {
                let count = bytes.iter().take_while(|&&byte| byte == 0).count();
                (Self::Padding { count }, &bytes[count..])
            }
            1 => (Self::Ping, rest),
            6 => return Self::crypto(rest),
            0x1e => (Self::HandshakeDone, rest),
            _ => return Err(FrameError::UnsupportedType(kind)),
        };
        Ok((frame, remaining))
    }

    fn crypto(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), FrameError> {
        let (offset, _, rest) = VarInt::decode(bytes).map_err(|_| FrameError::Truncated)?;
        let (length, _, rest) = VarInt::decode(rest).map_err(|_| FrameError::Truncated)?;
        if length.get() > VarInt::MAX - offset.get() {
            return Err(FrameError::CryptoRange);
        }
        let length = usize::try_from(length.get()).map_err(|_| FrameError::Truncated)?;
        let (data, remaining) = rest.split_at_checked(length).ok_or(FrameError::Truncated)?;
        Ok((Self::Crypto { offset, data }, remaining))
    }
}

/// A frame cannot be decoded by the current v1 decoder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Input ended before the complete frame.
    Truncated,
    /// The frame type is not in its shortest encoding.
    NonMinimalType,
    /// This decoder does not implement the supplied type.
    UnsupportedType(VarInt),
    /// The end of CRYPTO data exceeds the 62-bit stream bound.
    CryptoRange,
}

impl fmt::Display for FrameError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => out.write_str("truncated QUIC frame"),
            Self::NonMinimalType => out.write_str("non-minimal QUIC frame type"),
            Self::UnsupportedType(kind) => {
                write!(out, "unsupported QUIC frame type {}", kind.get())
            }
            Self::CryptoRange => out.write_str("QUIC CRYPTO data exceeds the 62-bit stream bound"),
        }
    }
}

impl std::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_consecutive_frames_and_borrows_handshake_data() {
        let bytes = [0, 0, 1, 6, 0x40, 0x04, 2, 0xaa, 0xbb, 0x1e];
        let (padding, rest) = FrameRef::parse(&bytes).unwrap();
        assert_eq!(padding, FrameRef::Padding { count: 2 });
        let (ping, rest) = FrameRef::parse(rest).unwrap();
        assert_eq!(ping, FrameRef::Ping);
        let (crypto, rest) = FrameRef::parse(rest).unwrap();
        let FrameRef::Crypto { offset, data } = crypto else {
            panic!("expected cryptographic data");
        };
        assert_eq!(offset.get(), 4);
        assert_eq!(data, &bytes[7..9]);
        assert_eq!(data.as_ptr(), bytes[7..].as_ptr());
        assert_eq!(
            FrameRef::parse(rest),
            Ok((FrameRef::HandshakeDone, &[][..]))
        );
    }

    #[test]
    fn rejects_partial_frames_and_never_tries_to_guess_unknown_frame_boundaries() {
        let bytes = [6, 0x40, 1, 2, 0xaa, 0xbb];
        for i in 0..bytes.len() {
            assert_eq!(FrameRef::parse(&bytes[..i]), Err(FrameError::Truncated));
        }
        assert_eq!(FrameRef::parse(&[0x40, 1]), Err(FrameError::NonMinimalType));
        assert_eq!(
            FrameRef::parse(&[2, 1]),
            Err(FrameError::UnsupportedType(VarInt::new(2).unwrap()))
        );
    }

    #[test]
    fn rejects_crypto_range_overflow_but_allows_empty_at_maximum_offset() {
        let mut bytes = [0xff; 10];
        bytes[0] = 6;
        bytes[9] = 1;
        assert_eq!(FrameRef::parse(&bytes), Err(FrameError::CryptoRange));
        bytes[9] = 0;
        assert_eq!(
            FrameRef::parse(&bytes),
            Ok((
                FrameRef::Crypto {
                    offset: VarInt::new(VarInt::MAX).unwrap(),
                    data: &[]
                },
                &[][..]
            ))
        );
    }
}

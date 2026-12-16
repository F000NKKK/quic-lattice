use core::fmt;
use quic_lattice_model::{StreamId, VarInt};

use crate::connection_close::{APPLICATION_CLOSE, TRANSPORT_CLOSE};
use crate::connection_id_frame::{NEW_CONNECTION_ID, RETIRE_CONNECTION_ID};
use crate::flow_credit::{MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS_BIDI, MAX_STREAMS_UNI};
use crate::path_probe::{PATH_CHALLENGE, PATH_RESPONSE};
use crate::stream_control::{RESET_STREAM, STOP_SENDING};
use crate::{
    AckFrameRef, ConnectionCloseRef, ConnectionIdFrame, FlowCredit, PathProbe, StreamControl,
};

pub(crate) const STREAM_FRAME_BASE: u8 = 0x08;
pub(crate) const STREAM_FRAME_FIN: u8 = 0x01;
pub(crate) const STREAM_FRAME_LEN: u8 = 0x02;
pub(crate) const STREAM_FRAME_OFFSET: u8 = 0x04;

pub(crate) const CRYPTO_FRAME_TYPE: u8 = 0x06;
const CRYPTO_TYPE_VALUE: u64 = CRYPTO_FRAME_TYPE as u64;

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
    /// Acknowledged packet ranges and optional ECN counters.
    Ack(AckFrameRef<'a>),
    /// Stream-local cancellation and error information.
    StreamControl(StreamControl),
    /// Handshake bytes at an offset within an encryption level.
    Crypto {
        /// Offset within that level's cryptographic byte stream.
        offset: VarInt,
        /// Borrowed handshake bytes.
        data: &'a [u8],
    },
    /// Bytes from an application stream (RFC 9000 §19.8).
    Stream {
        /// Checked connection-scoped stream ID.
        id: StreamId,
        /// Byte offset in this direction of the stream, zero if absent.
        offset: VarInt,
        /// Borrowed application data.
        data: &'a [u8],
        /// Whether these bytes end the stream direction.
        fin: bool,
    },
    /// Credits advertised by the receiver (RFC 9000 §§19.9–19.11).
    Credit(FlowCredit),
    /// Connection-wide close, with reason bytes borrowed from the packet.
    ConnectionClose(ConnectionCloseRef<'a>),
    /// A connection-ID advertisement or retirement.
    ConnectionId(ConnectionIdFrame<'a>),
    /// A borrowed reachability challenge or its response.
    PathProbe(PathProbe<'a>),
    /// The server's handshake confirmation marker.
    HandshakeDone,
}

impl<'a> FrameRef<'a> {
    /// Parses one frame or one group of adjacent PADDING bytes and returns
    /// the remaining bytes. This does not authenticate data or enforce which
    /// frames may appear in a packet type or be sent by a specific endpoint.
    /// Unknown frame types cannot safely be skipped by this decoder.
    /// Input must stop at the current packet payload boundary: a STREAM frame
    /// without a length consumes the rest of that packet.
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
            kind @ (2 | 3) => {
                let (ack, tail) = AckFrameRef::parse(rest, kind == 3)?;
                (Self::Ack(ack), tail)
            }
            kind @ (RESET_STREAM | STOP_SENDING) => {
                let (control, tail) = StreamControl::decode(kind, rest)?;
                (Self::StreamControl(control), tail)
            }
            CRYPTO_TYPE_VALUE => return Self::crypto(rest),
            flags @ 0x08..=0x0f => return Self::stream(flags, rest),
            MAX_DATA | MAX_STREAM_DATA | MAX_STREAMS_BIDI | MAX_STREAMS_UNI => {
                let (credit, tail) = FlowCredit::decode(kind.get(), rest)?;
                (Self::Credit(credit), tail)
            }
            kind @ (NEW_CONNECTION_ID | RETIRE_CONNECTION_ID) => {
                let (update, tail) = ConnectionIdFrame::decode(kind, rest)?;
                (Self::ConnectionId(update), tail)
            }
            kind @ (PATH_CHALLENGE | PATH_RESPONSE) => {
                let (probe, tail) = PathProbe::decode(kind, rest)?;
                (Self::PathProbe(probe), tail)
            }
            kind @ (TRANSPORT_CLOSE | APPLICATION_CLOSE) => {
                let (close, tail) = ConnectionCloseRef::decode(kind, rest)?;
                (Self::ConnectionClose(close), tail)
            }
            0x1e => (Self::HandshakeDone, rest),
            _ => return Err(FrameError::UnsupportedType(kind)),
        };
        Ok((frame, remaining))
    }

    fn crypto(bytes: &'a [u8]) -> Result<(Self, &'a [u8]), FrameError> {
        let (offset, rest) = field(bytes)?;
        let (length, rest) = field(rest)?;
        let (data, remaining) = payload(offset, length, rest, FrameError::CryptoRange)?;
        Ok((Self::Crypto { offset, data }, remaining))
    }

    fn stream(flags: u64, bytes: &'a [u8]) -> Result<(Self, &'a [u8]), FrameError> {
        let (id, rest) = field(bytes)?;
        let (offset, rest) = if flags & u64::from(STREAM_FRAME_OFFSET) != 0 {
            field(rest)?
        } else {
            (VarInt::ZERO, rest)
        };
        let (length, rest) = if flags & u64::from(STREAM_FRAME_LEN) != 0 {
            field(rest)?
        } else {
            let length = u64::try_from(rest.len()).map_err(|_| FrameError::StreamRange)?;
            (VarInt::new(length).ok_or(FrameError::StreamRange)?, rest)
        };
        let (data, remaining) = payload(offset, length, rest, FrameError::StreamRange)?;
        Ok((
            Self::Stream {
                id: StreamId::from_varint(id),
                offset,
                data,
                fin: flags & u64::from(STREAM_FRAME_FIN) != 0,
            },
            remaining,
        ))
    }
}

pub(crate) fn field(bytes: &[u8]) -> Result<(VarInt, &[u8]), FrameError> {
    VarInt::decode(bytes)
        .map(|(value, _, rest)| (value, rest))
        .map_err(|_| FrameError::Truncated)
}

pub(crate) const fn in_stream_bounds(offset: VarInt, length: VarInt) -> bool {
    length.get() <= VarInt::MAX - offset.get()
}

fn payload(
    offset: VarInt,
    length: VarInt,
    bytes: &[u8],
    range_error: FrameError,
) -> Result<(&[u8], &[u8]), FrameError> {
    if !in_stream_bounds(offset, length) {
        return Err(range_error);
    }
    let count = usize::try_from(length.get()).map_err(|_| FrameError::Truncated)?;
    bytes.split_at_checked(count).ok_or(FrameError::Truncated)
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
    /// The end of STREAM data exceeds the 62-bit stream bound.
    StreamRange,
    /// MAX_STREAMS exceeds the maximum count for one direction.
    StreamCountRange,
    /// An advertised connection ID is outside the permitted length range.
    ConnectionIdLength,
    /// NEW_CONNECTION_ID would retire past its own sequence.
    ConnectionIdRetirementOrder,
    /// An acknowledgment range extends before packet zero.
    AckRange,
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
            Self::StreamRange => out.write_str("QUIC STREAM data exceeds the 62-bit stream bound"),
            Self::StreamCountRange => out.write_str("QUIC MAX_STREAMS count exceeds 2^60"),
            Self::ConnectionIdLength => out.write_str("invalid QUIC NEW_CONNECTION_ID length"),
            Self::ConnectionIdRetirementOrder => {
                out.write_str("QUIC Retire Prior To exceeds sequence")
            }
            Self::AckRange => out.write_str("QUIC ACK range extends before packet zero"),
        }
    }
}

impl std::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_flow_credit_and_leaves_the_following_frame() {
        for fixture in [
            &[0x10, 0x40, 0x41, 1][..],
            &[0x11, 4, 0x40, 0x41, 1],
            &[0x12, 0, 1],
            &[0x13, 0x40, 0x40, 1],
        ] {
            let (_, tail) = FrameRef::parse(fixture).unwrap();
            assert_eq!(tail.as_ptr(), fixture[fixture.len() - 1..].as_ptr());
            assert_eq!(FrameRef::parse(tail), Ok((FrameRef::Ping, &[][..])));
            for i in 0..fixture.len() - 1 {
                assert_eq!(FrameRef::parse(&fixture[..i]), Err(FrameError::Truncated));
            }
        }
    }

    #[test]
    fn all_stream_flags_leave_the_correct_suffix() {
        for flags in 0x08..=0x0f {
            let mut packet = vec![flags, 0x40, 0x41];
            if flags & 4 != 0 {
                packet.extend([0x40, 9]);
            }
            if flags & 2 != 0 {
                packet.push(2);
            }
            let start = packet.len();
            packet.extend([0xda, 0xdb, 1]);
            let (frame, remaining) = FrameRef::parse(&packet).unwrap();
            let FrameRef::Stream {
                id,
                offset,
                data,
                fin,
            } = frame
            else {
                panic!("expected stream data");
            };
            assert_eq!(id.get(), 65);
            assert_eq!(offset.get(), if flags & 4 != 0 { 9 } else { 0 });
            assert_eq!(fin, flags & 1 != 0);
            assert_eq!(data.as_ptr(), packet[start..].as_ptr());
            if flags & 2 != 0 {
                assert_eq!(data, [0xda, 0xdb]);
                assert_eq!(FrameRef::parse(remaining), Ok((FrameRef::Ping, &[][..])));
            } else {
                assert_eq!(data, [0xda, 0xdb, 1]);
                assert!(remaining.is_empty());
            }
        }
    }

    #[test]
    fn stream_rejects_truncation_and_an_invalid_end_but_accepts_empty_fin() {
        let bytes = [0x0f, 0, 0x40, 0, 2, 0xa0, 0xb0];
        for i in 0..bytes.len() {
            assert_eq!(FrameRef::parse(&bytes[..i]), Err(FrameError::Truncated));
        }
        let mut bytes = [0xff; 11];
        bytes[0] = 0x0f;
        bytes[1] = 0;
        bytes[10] = 1;
        assert_eq!(FrameRef::parse(&bytes), Err(FrameError::StreamRange));
        bytes[10] = 0;
        let (frame, remaining) = FrameRef::parse(&bytes).unwrap();
        assert!(remaining.is_empty());
        assert!(
            matches!(frame, FrameRef::Stream { offset, data: [], fin: true, .. } if offset.get() == VarInt::MAX)
        );
    }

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
            FrameRef::parse(&[7, 1]),
            Err(FrameError::UnsupportedType(VarInt::new(7).unwrap()))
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

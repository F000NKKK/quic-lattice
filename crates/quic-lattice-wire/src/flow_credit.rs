use core::fmt;
use quic_lattice_model::{Direction, MAX_STREAM_COUNT, StreamId, VarInt};

use crate::frame::{FrameError, field};

pub(crate) const MAX_DATA: u64 = 0x10;
pub(crate) const MAX_STREAM_DATA: u64 = 0x11;
pub(crate) const MAX_STREAMS_BIDI: u64 = 0x12;
pub(crate) const MAX_STREAMS_UNI: u64 = 0x13;

/// A QUIC v1 flow-credit advertisement, per RFC 9000 §§19.9–19.11.
///
/// Sending and receiving this frame does not itself enforce the encryption
/// level, stream role, or monotonic flow-control state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowCredit {
    /// Maximum cumulative data across the connection.
    MaxData(VarInt),
    /// Maximum byte offset on one stream in the sender's receive direction.
    MaxStreamData {
        /// Stream for which credit was granted.
        id: StreamId,
        /// Exclusive byte bound.
        limit: VarInt,
    },
    /// Cumulative streams the peer may initiate, including closed streams.
    MaxStreams {
        /// Class of streams to which the count applies.
        direction: Direction,
        /// Maximum count, no greater than 2^60.
        count: VarInt,
    },
}

impl FlowCredit {
    /// Returns the canonical encoded size, if the credit is representable.
    pub fn encoded_len(self) -> Result<usize, CreditEncodeError> {
        self.layout().map(|(_, _, _, len)| len)
    }

    /// Writes one canonical frame and returns the unwritten suffix.
    /// A rejected count or a short output leaves the entire buffer unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<&mut [u8], CreditEncodeError> {
        let (kind, id, limit, len) = self.layout()?;
        let (frame, remainder) = output
            .split_at_mut_checked(len)
            .ok_or(CreditEncodeError::ShortOutput)?;
        frame[0] = kind;
        let mut tail = &mut frame[1..];
        if let Some(id) = id {
            tail = id.encode(tail).expect("stream ID width was preflighted");
        }
        limit.encode(tail).expect("credit width was preflighted");
        Ok(remainder)
    }

    fn layout(self) -> Result<(u8, Option<VarInt>, VarInt, usize), CreditEncodeError> {
        let (kind, id, limit) = match self {
            Self::MaxData(limit) => (MAX_DATA, None, limit),
            Self::MaxStreamData { id, limit } => (MAX_STREAM_DATA, Some(id.into()), limit),
            Self::MaxStreams { direction, count } => {
                if count.get() > MAX_STREAM_COUNT {
                    return Err(CreditEncodeError::StreamCountRange);
                }
                (
                    match direction {
                        Direction::Bidirectional => MAX_STREAMS_BIDI,
                        Direction::Unidirectional => MAX_STREAMS_UNI,
                    },
                    None,
                    count,
                )
            }
        };
        let len = 1
            + id.map_or(0, |id: VarInt| id.minimum_width().bytes())
            + limit.minimum_width().bytes();
        Ok((kind as u8, id, limit, len))
    }

    pub(crate) fn decode(kind: u64, bytes: &[u8]) -> Result<(Self, &[u8]), FrameError> {
        let (value, rest) = field(bytes)?;
        match kind {
            MAX_DATA => Ok((Self::MaxData(value), rest)),
            MAX_STREAM_DATA => {
                let (limit, tail) = field(rest)?;
                Ok((
                    Self::MaxStreamData {
                        id: value.into(),
                        limit,
                    },
                    tail,
                ))
            }
            MAX_STREAMS_BIDI | MAX_STREAMS_UNI => {
                if value.get() > MAX_STREAM_COUNT {
                    return Err(FrameError::StreamCountRange);
                }
                let direction = if kind == MAX_STREAMS_BIDI {
                    Direction::Bidirectional
                } else {
                    Direction::Unidirectional
                };
                Ok((
                    Self::MaxStreams {
                        direction,
                        count: value,
                    },
                    rest,
                ))
            }
            _ => unreachable!("caller recognized flow-credit type"),
        }
    }
}

/// A flow-credit frame could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreditEncodeError {
    /// Output cannot hold the full canonical frame.
    ShortOutput,
    /// The advertised stream count exceeds 2^60.
    StreamCountRange,
}

impl fmt::Display for CreditEncodeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::ShortOutput => "insufficient output space for QUIC flow credit",
            Self::StreamCountRange => "QUIC MAX_STREAMS count exceeds 2^60",
        })
    }
}

impl std::error::Error for CreditEncodeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FrameRef;

    fn v(value: u64) -> VarInt {
        VarInt::new(value).unwrap()
    }

    #[test]
    fn encodes_all_credit_frames_with_exact_bytes_and_no_partial_write() {
        for (frame, fixture) in [
            (FlowCredit::MaxData(v(65)), &[0x10, 0x40, 65][..]),
            (
                FlowCredit::MaxStreamData {
                    id: v(4).into(),
                    limit: v(0x4000),
                },
                &[0x11, 4, 0x80, 0, 0x40, 0],
            ),
            (
                FlowCredit::MaxStreams {
                    direction: Direction::Bidirectional,
                    count: v(0),
                },
                &[0x12, 0],
            ),
            (
                FlowCredit::MaxStreams {
                    direction: Direction::Unidirectional,
                    count: v(MAX_STREAM_COUNT),
                },
                &[0x13, 0xd0, 0, 0, 0, 0, 0, 0, 0],
            ),
        ] {
            assert_eq!(frame.encoded_len(), Ok(fixture.len()));
            let mut out = [0xaa; 20];
            for i in 0..fixture.len() {
                assert_eq!(
                    frame.encode(&mut out[..i]),
                    Err(CreditEncodeError::ShortOutput)
                );
                assert_eq!(out, [0xaa; 20]);
            }
            frame.encode(&mut out).unwrap()[0] = 1;
            assert_eq!(&out[..fixture.len()], fixture);
            assert_eq!(
                FrameRef::parse(&out[..fixture.len() + 1]),
                Ok((FrameRef::Credit(frame), &[1][..]))
            );
            assert!(out[fixture.len() + 1..].iter().all(|&b| b == 0xaa));
        }
    }

    #[test]
    fn rejects_excessive_stream_counts_but_not_62_bit_data_credit() {
        let excess = v(MAX_STREAM_COUNT + 1);
        for (kind, direction) in [
            (0x12, Direction::Bidirectional),
            (0x13, Direction::Unidirectional),
        ] {
            let frame = FlowCredit::MaxStreams {
                direction,
                count: excess,
            };
            let mut out = [0xcc; 10];
            assert_eq!(
                frame.encoded_len(),
                Err(CreditEncodeError::StreamCountRange)
            );
            assert_eq!(
                frame.encode(&mut out),
                Err(CreditEncodeError::StreamCountRange)
            );
            assert_eq!(out, [0xcc; 10]);
            out[0] = kind;
            excess.encode(&mut out[1..]).unwrap();
            assert_eq!(FrameRef::parse(&out), Err(FrameError::StreamCountRange));
        }
        let max = FlowCredit::MaxData(v(VarInt::MAX));
        let mut out = [0xff; 9];
        assert!(max.encode(&mut out).unwrap().is_empty());
        assert_eq!(FrameRef::parse(&out), Ok((FrameRef::Credit(max), &[][..])));
        // Only the frame type, not its fields, must use the shortest encoding.
        assert_eq!(
            FrameRef::parse(&[0x10, 0x40, 1]),
            Ok((FrameRef::Credit(FlowCredit::MaxData(v(1))), &[][..]))
        );
        assert_eq!(
            FrameRef::parse(&[0x40, 0x10, 1]),
            Err(FrameError::NonMinimalType)
        );
    }
}

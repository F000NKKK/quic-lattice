use core::fmt;
use quic_lattice_model::{ApplicationErrorCode, StreamId, VarInt};

use crate::frame::{FrameError, field};

pub(crate) const RESET_STREAM: u64 = 0x04;
pub(crate) const STOP_SENDING: u64 = 0x05;

/// Cancellation of an individual QUIC stream direction (RFC 9000 §§19.4–19.5).
/// Packet-space and stream-role checks belong to the connection driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamControl {
    /// Sender abandons its direction and declares its final byte offset.
    Reset {
        /// Stream identifier.
        id: StreamId,
        /// Application error code.
        code: ApplicationErrorCode,
        /// Final offset for receive-credit accounting, including any gaps.
        final_size: VarInt,
    },
    /// Receiver asks the peer to abandon its sending direction.
    StopSending {
        /// Stream identifier.
        id: StreamId,
        /// Application error code.
        code: ApplicationErrorCode,
    },
}

impl StreamControl {
    fn layout(self) -> (u8, VarInt, VarInt, Option<VarInt>) {
        match self {
            Self::Reset {
                id,
                code,
                final_size,
            } => (RESET_STREAM as u8, id.into(), code.into(), Some(final_size)),
            Self::StopSending { id, code } => (STOP_SENDING as u8, id.into(), code.into(), None),
        }
    }

    /// The length of the canonical frame.
    pub fn encoded_len(self) -> usize {
        let (_, id, code, size) = self.layout();
        1 + id.minimum_width().bytes()
            + code.minimum_width().bytes()
            + size.map_or(0, |n| n.minimum_width().bytes())
    }

    /// Writes directly to caller storage and returns the unwritten suffix.
    /// A short output is unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<&mut [u8], StreamControlEncodeError> {
        let (kind, id, code, size) = self.layout();
        let (frame, remaining) = output
            .split_at_mut_checked(self.encoded_len())
            .ok_or(StreamControlEncodeError)?;
        frame[0] = kind;
        let tail = id.encode(&mut frame[1..]).expect("ID width checked");
        let tail = code.encode(tail).expect("code width checked");
        if let Some(size) = size {
            size.encode(tail).expect("final size width checked");
        }
        Ok(remaining)
    }

    pub(crate) fn decode(kind: u64, bytes: &[u8]) -> Result<(Self, &[u8]), FrameError> {
        let (id, rest) = field(bytes)?;
        let (code, rest) = field(rest)?;
        let id = id.into();
        let code = code.into();
        match kind {
            RESET_STREAM => {
                let (final_size, rest) = field(rest)?;
                Ok((
                    Self::Reset {
                        id,
                        code,
                        final_size,
                    },
                    rest,
                ))
            }
            STOP_SENDING => Ok((Self::StopSending { id, code }, rest)),
            _ => unreachable!("caller checked frame type"),
        }
    }
}

/// Insufficient output for a whole stream control frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamControlEncodeError;

impl fmt::Display for StreamControlEncodeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("insufficient output space for QUIC stream control")
    }
}
impl std::error::Error for StreamControlEncodeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FrameRef;

    #[test]
    fn encodes_and_decodes_exact_boundaries_without_touching_suffix() {
        let id = StreamId::new(4).unwrap();
        let code = ApplicationErrorCode::new(3).unwrap();
        for (frame, bytes) in [
            (StreamControl::StopSending { id, code }, &[5, 4, 3][..]),
            (
                StreamControl::Reset {
                    id,
                    code,
                    final_size: VarInt::new(64).unwrap(),
                },
                &[4, 4, 3, 0x40, 64],
            ),
        ] {
            let mut out = [1; 16];
            let end = frame.encoded_len();
            assert_eq!(frame.encode(&mut out).unwrap().len(), 16 - end);
            assert_eq!(&out[..end], bytes);
            let (decoded, tail) = FrameRef::parse(&out).unwrap();
            assert_eq!(decoded, FrameRef::StreamControl(frame));
            assert_eq!(tail.as_ptr(), out[end..].as_ptr());
            assert_eq!(FrameRef::parse(tail).unwrap().0, FrameRef::Ping);
            for len in 0..end {
                assert_eq!(FrameRef::parse(&out[..len]), Err(FrameError::Truncated));
                let mut short = [0xaa; 16];
                assert_eq!(
                    frame.encode(&mut short[..len]),
                    Err(StreamControlEncodeError)
                );
                assert_eq!(short, [0xaa; 16]);
            }
        }
    }
}

use core::fmt;
use quic_lattice_model::{ApplicationErrorCode, VarInt};

use crate::frame::{FrameError, field};

pub(crate) const TRANSPORT_CLOSE: u64 = 0x1c;
pub(crate) const APPLICATION_CLOSE: u64 = 0x1d;

/// The error space and fields of a QUIC CONNECTION_CLOSE frame (RFC 9000 §19.19).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseKind {
    /// QUIC transport error.
    Transport {
        /// Error code in the transport namespace; unknown codes are preserved.
        code: VarInt,
        /// Triggering frame type, or zero when not applicable.
        frame_type: VarInt,
    },
    /// Error in the application protocol's namespace.
    Application(ApplicationErrorCode),
}

impl CloseKind {
    fn layout(
        self,
        reason_len: usize,
    ) -> Result<(u8, VarInt, Option<VarInt>, VarInt, usize), CloseEncodeError> {
        let len = u64::try_from(reason_len)
            .ok()
            .and_then(VarInt::new)
            .ok_or(CloseEncodeError::ReasonLength)?;
        let (kind, code, triggering) = match self {
            Self::Transport { code, frame_type } => (TRANSPORT_CLOSE as u8, code, Some(frame_type)),
            Self::Application(code) => (APPLICATION_CLOSE as u8, code.into(), None),
        };
        let prefix = 1
            + code.minimum_width().bytes()
            + triggering.map_or(0, |n| n.minimum_width().bytes())
            + len.minimum_width().bytes();
        Ok((kind, code, triggering, len, prefix))
    }

    /// Returns the canonical encoded size, including a reason of the given length.
    pub fn encoded_len(self, reason_len: usize) -> Result<usize, CloseEncodeError> {
        let (_, _, _, _, prefix) = self.layout(reason_len)?;
        prefix
            .checked_add(reason_len)
            .ok_or(CloseEncodeError::ReasonLength)
    }

    /// Writes the prefix then lends out the reason and unused suffix directly
    /// in the caller's packet. Insufficient capacity leaves the output unchanged.
    pub fn prepare(
        self,
        reason_len: usize,
        output: &mut [u8],
    ) -> Result<(&mut [u8], &mut [u8]), CloseEncodeError> {
        let (kind, code, triggering, len, prefix) = self.layout(reason_len)?;
        let need = prefix
            .checked_add(reason_len)
            .ok_or(CloseEncodeError::ReasonLength)?;
        let (frame, remaining) = output
            .split_at_mut_checked(need)
            .ok_or(CloseEncodeError::ShortOutput)?;
        let (head, reason) = frame.split_at_mut(prefix);
        head[0] = kind;
        let mut tail = code
            .encode(&mut head[1..])
            .expect("error code width preflighted");
        if let Some(triggering) = triggering {
            tail = triggering
                .encode(tail)
                .expect("frame type width preflighted");
        }
        len.encode(tail).expect("reason length width preflighted");
        Ok((reason, remaining))
    }
}

/// Parsed close frame borrowing the exact reason bytes from the packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionCloseRef<'a> {
    /// Error namespace, error code and optional triggering frame.
    pub kind: CloseKind,
    /// Optional diagnostic bytes. Invalid UTF-8 is preserved; use a checked
    /// conversion before presenting a message.
    pub reason: &'a [u8],
}

impl<'a> ConnectionCloseRef<'a> {
    pub(crate) fn decode(kind: u64, bytes: &'a [u8]) -> Result<(Self, &'a [u8]), FrameError> {
        let (code, rest) = field(bytes)?;
        let (kind, rest) = match kind {
            TRANSPORT_CLOSE => {
                let (frame_type, rest) = field(rest)?;
                (CloseKind::Transport { code, frame_type }, rest)
            }
            APPLICATION_CLOSE => (CloseKind::Application(code.into()), rest),
            _ => unreachable!("caller checked connection close frame type"),
        };
        let (len, rest) = field(rest)?;
        let bytes = usize::try_from(len.get()).map_err(|_| FrameError::Truncated)?;
        let (reason, remaining) = rest.split_at_checked(bytes).ok_or(FrameError::Truncated)?;
        Ok((Self { kind, reason }, remaining))
    }
}

/// A close frame cannot be prepared in the requested output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseEncodeError {
    /// Reason length is not representable in a QUIC frame.
    ReasonLength,
    /// Output has insufficient capacity for the whole frame.
    ShortOutput,
}

impl fmt::Display for CloseEncodeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::ReasonLength => "QUIC close reason length is out of range",
            Self::ShortOutput => "insufficient output space for QUIC connection close",
        })
    }
}
impl std::error::Error for CloseEncodeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FrameRef;

    #[test]
    fn both_close_types_borrow_reason_and_leave_next_frame() {
        let v = |n| VarInt::new(n).unwrap();
        for (kind, prefix) in [
            (
                CloseKind::Transport {
                    code: v(7),
                    frame_type: v(8),
                },
                &[0x1c, 7, 8, 2][..],
            ),
            (
                CloseKind::Application(ApplicationErrorCode::new(65).unwrap()),
                &[0x1d, 0x40, 65, 2],
            ),
        ] {
            let mut out = [1; 16];
            let end = kind.encoded_len(2).unwrap();
            let (reason, suffix) = kind.prepare(2, &mut out).unwrap();
            assert_eq!(suffix.len(), 16 - end);
            reason.copy_from_slice(&[0xff, b'x']);
            assert_eq!(&out[..prefix.len()], prefix);
            let (FrameRef::ConnectionClose(decoded), tail) = FrameRef::parse(&out).unwrap() else {
                panic!("expected close")
            };
            assert_eq!(decoded.kind, kind);
            assert_eq!(decoded.reason.as_ptr(), out[prefix.len()..].as_ptr());
            assert_eq!(decoded.reason, [0xff, b'x']);
            assert_eq!(FrameRef::parse(tail).unwrap().0, FrameRef::Ping);
            for len in 0..end {
                assert_eq!(FrameRef::parse(&out[..len]), Err(FrameError::Truncated));
                let mut short = [0xaa; 16];
                assert_eq!(
                    kind.prepare(2, &mut short[..len]),
                    Err(CloseEncodeError::ShortOutput)
                );
                assert_eq!(short, [0xaa; 16]);
            }
        }
    }
}

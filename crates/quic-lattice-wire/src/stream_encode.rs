use core::fmt;
use quic_lattice_model::{StreamId, VarInt};

use crate::frame::{
    STREAM_FRAME_BASE, STREAM_FRAME_FIN, STREAM_FRAME_LEN, STREAM_FRAME_OFFSET, in_stream_bounds,
};

/// An error preparing a QUIC v1 STREAM frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamEncodeError {
    /// Offset plus payload length is outside the 62-bit stream bound.
    Range,
    /// The output slice cannot accommodate the full frame.
    ShortOutput,
}

impl fmt::Display for StreamEncodeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Range => "QUIC STREAM data exceeds the 62-bit stream bound",
            Self::ShortOutput => "insufficient output space for QUIC STREAM frame",
        })
    }
}

impl std::error::Error for StreamEncodeError {}

/// Preflighted encoder for an explicitly length-delimited QUIC v1 STREAM frame.
///
/// It writes only the header, then lends space for the application bytes.
/// An explicit Length allows later frames to share the same packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamFrameEncoder {
    ty: u8,
    id: VarInt,
    offset: VarInt,
    data_len: VarInt,
    header_len: usize,
    encoded_len: usize,
}

impl StreamFrameEncoder {
    /// Validates stream offset and payload length without touching output bytes.
    pub fn new(
        id: StreamId,
        offset: VarInt,
        fin: bool,
        payload_len: usize,
    ) -> Result<Self, StreamEncodeError> {
        let data_len = u64::try_from(payload_len)
            .ok()
            .and_then(VarInt::new)
            .filter(|&len| in_stream_bounds(offset, len))
            .ok_or(StreamEncodeError::Range)?;
        let id = VarInt::from(id);
        let mut ty = STREAM_FRAME_BASE | STREAM_FRAME_LEN;
        if fin {
            ty |= STREAM_FRAME_FIN;
        }
        let mut header_len = 1 + id.minimum_width().bytes() + data_len.minimum_width().bytes();
        if offset != VarInt::ZERO {
            header_len += offset.minimum_width().bytes();
            ty |= STREAM_FRAME_OFFSET;
        }
        let encoded_len = header_len
            .checked_add(payload_len)
            .ok_or(StreamEncodeError::ShortOutput)?;
        Ok(Self {
            ty,
            id,
            offset,
            data_len,
            header_len,
            encoded_len,
        })
    }

    /// Total space for the frame, including application bytes.
    pub const fn encoded_len(&self) -> usize {
        self.encoded_len
    }

    /// Writes the header and returns disjoint slices for this frame's payload
    /// and the unused output. The caller must fill the payload before sending.
    /// On failure no output is changed.
    pub fn prepare<'a>(
        &self,
        output: &'a mut [u8],
    ) -> Result<(&'a mut [u8], &'a mut [u8]), StreamEncodeError> {
        let (frame, remaining) = output
            .split_at_mut_checked(self.encoded_len)
            .ok_or(StreamEncodeError::ShortOutput)?;
        let (header, payload) = frame.split_at_mut(self.header_len);
        header[0] = self.ty;
        let mut fields = self
            .id
            .encode(&mut header[1..])
            .expect("stream ID width checked");
        if self.offset != VarInt::ZERO {
            fields = self
                .offset
                .encode(fields)
                .expect("stream offset width checked");
        }
        self.data_len
            .encode(fields)
            .expect("stream length width checked");
        Ok((payload, remaining))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::FrameRef;

    #[test]
    fn writer_borrows_payload_and_never_touches_following_frames() {
        let id = StreamId::new(65).unwrap();
        let offset = VarInt::new(64).unwrap();
        let layout = StreamFrameEncoder::new(id, offset, true, 3).unwrap();
        assert_eq!(layout.encoded_len(), 9);
        let mut bytes = [0xcc; 16];
        let base = bytes.as_ptr();
        let (payload, rest) = layout.prepare(&mut bytes).unwrap();
        assert_eq!(payload.as_ptr(), base.wrapping_add(6));
        assert_eq!(payload, &[0xcc; 3]);
        assert_eq!(rest, &[0xcc; 7]);
        payload.copy_from_slice(b"dns");
        rest[0] = 1;
        assert_eq!(
            &bytes[..10],
            &[0x0f, 0x40, 65, 0x40, 64, 3, b'd', b'n', b's', 1]
        );
        let (frame, remaining) = FrameRef::parse(&bytes[..10]).unwrap();
        assert_eq!(
            frame,
            FrameRef::Stream {
                id,
                offset,
                fin: true,
                data: b"dns"
            }
        );
        assert_eq!(remaining, &[1]);
    }

    #[test]
    fn empty_fin_uses_zero_offset_and_failures_leave_buffers_untouched() {
        let id = StreamId::new(0).unwrap();
        let empty = StreamFrameEncoder::new(id, VarInt::ZERO, true, 0).unwrap();
        let mut bytes = [0xcd; 8];
        for i in 0..empty.encoded_len() {
            assert_eq!(
                empty.prepare(&mut bytes[..i]).unwrap_err(),
                StreamEncodeError::ShortOutput
            );
            assert_eq!(bytes, [0xcd; 8]);
        }
        let (payload, tail) = empty.prepare(&mut bytes).unwrap();
        assert!(payload.is_empty());
        assert_eq!(tail, &[0xcd; 5]);
        assert_eq!(&bytes[..3], &[0x0b, 0, 0]);
        assert!(matches!(
            StreamFrameEncoder::new(id, VarInt::new(VarInt::MAX).unwrap(), false, 1),
            Err(StreamEncodeError::Range)
        ));
    }
}

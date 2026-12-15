use core::fmt;
use quic_lattice_model::VarInt;

use crate::{AckEcn, AckRange};

/// An acknowledgment could not be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckEncodeError {
    /// An ACK frame must acknowledge at least one packet.
    EmptyRanges,
    /// A range is reversed or contains a number above QUIC's 62-bit maximum.
    InvalidRange,
    /// Ranges must descend and be separated by at least one unacknowledged packet.
    RangeOrder,
    /// The frame length cannot be represented on this platform.
    LengthOverflow,
    /// The caller's output cannot hold the full frame.
    BufferTooSmall,
}

impl fmt::Display for AckEncodeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::EmptyRanges => "QUIC ACK requires at least one range",
            Self::InvalidRange => "invalid QUIC ACK packet range",
            Self::RangeOrder => "QUIC ACK ranges overlap, touch, or are not descending",
            Self::LengthOverflow => "QUIC ACK length overflows this platform",
            Self::BufferTooSmall => "output cannot hold QUIC ACK",
        })
    }
}

impl std::error::Error for AckEncodeError {}

/// Returns the exact byte count for an ACK or ACK_ECN frame.
///
/// Ranges are inclusive and ordered by descending packet number. Merge
/// overlapping or touching ranges before calling. The delay must already be
/// in the wire units selected by the connection.
pub fn ack_encoded_len(
    ranges: &[AckRange],
    delay: VarInt,
    ecn: Option<AckEcn>,
) -> Result<usize, AckEncodeError> {
    let mut bytes = 0usize;
    visit(ranges, delay, ecn, |value| {
        bytes = bytes
            .checked_add(value.minimum_width().bytes())
            .ok_or(AckEncodeError::LengthOverflow)?;
        Ok(())
    })?;
    Ok(bytes)
}

/// A validated ACK/ACK_ECN layout borrowing the original ranges.
#[derive(Clone, Copy, Debug)]
pub struct AckFrameEncoder<'a> {
    ranges: &'a [AckRange],
    delay: VarInt,
    ecn: Option<AckEcn>,
    length: usize,
}

impl<'a> AckFrameEncoder<'a> {
    /// Validates frame structure and computes its size once.
    pub fn new(
        ranges: &'a [AckRange],
        delay: VarInt,
        ecn: Option<AckEcn>,
    ) -> Result<Self, AckEncodeError> {
        Ok(Self {
            ranges,
            delay,
            ecn,
            length: ack_encoded_len(ranges, delay, ecn)?,
        })
    }

    /// Byte count before packet overhead.
    pub const fn encoded_len(&self) -> usize {
        self.length
    }

    /// Writes without sizing the frame a second time. Returns the unused suffix.
    pub fn write<'output>(
        &self,
        output: &'output mut [u8],
    ) -> Result<&'output mut [u8], AckEncodeError> {
        let (frame, remaining) = output
            .split_at_mut_checked(self.length)
            .ok_or(AckEncodeError::BufferTooSmall)?;
        let mut written = 0;
        visit(self.ranges, self.delay, self.ecn, |value| {
            value
                .encode(&mut frame[written..])
                .map_err(|_| AckEncodeError::BufferTooSmall)?;
            written += value.minimum_width().bytes();
            Ok(())
        })?;
        Ok(remaining)
    }
}

/// Encodes a complete ACK or ACK_ECN into caller-owned storage without
/// allocating. Returns the unwritten suffix. An error leaves output unchanged.
///
/// This only encodes the supplied acknowledgment and does not check packet
/// authenticity, transmission history, or congestion state.
pub fn encode_ack<'a>(
    ranges: &[AckRange],
    delay: VarInt,
    ecn: Option<AckEcn>,
    output: &'a mut [u8],
) -> Result<&'a mut [u8], AckEncodeError> {
    AckFrameEncoder::new(ranges, delay, ecn)?.write(output)
}

fn number(value: u64) -> Result<VarInt, AckEncodeError> {
    VarInt::new(value).ok_or(AckEncodeError::InvalidRange)
}

fn range_length(range: AckRange) -> Result<VarInt, AckEncodeError> {
    number(range.largest)?;
    let length = range
        .largest
        .checked_sub(range.smallest)
        .ok_or(AckEncodeError::InvalidRange)?;
    number(length)
}

fn visit(
    ranges: &[AckRange],
    delay: VarInt,
    ecn: Option<AckEcn>,
    mut put: impl FnMut(VarInt) -> Result<(), AckEncodeError>,
) -> Result<(), AckEncodeError> {
    let (&first, rest) = ranges.split_first().ok_or(AckEncodeError::EmptyRanges)?;
    let count = u64::try_from(rest.len())
        .ok()
        .and_then(VarInt::new)
        .ok_or(AckEncodeError::LengthOverflow)?;
    put(number(if ecn.is_some() { 3 } else { 2 })?)?;
    put(number(first.largest)?)?;
    put(delay)?;
    put(count)?;
    put(range_length(first)?)?;
    let mut previous = first;
    for &range in rest {
        let length = range_length(range)?;
        let gap = previous
            .smallest
            .checked_sub(range.largest)
            .and_then(|distance| distance.checked_sub(2))
            .ok_or(AckEncodeError::RangeOrder)?;
        put(number(gap)?)?;
        put(length)?;
        previous = range;
    }
    if let Some(ecn) = ecn {
        for count in [ecn.ect0, ecn.ect1, ecn.ce] {
            put(count)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FrameRef;

    fn n(value: u64) -> VarInt {
        VarInt::new(value).unwrap()
    }

    fn range(smallest: u64, largest: u64) -> AckRange {
        AckRange { smallest, largest }
    }

    #[test]
    fn encodes_canonical_ack_and_round_trips_ecn() {
        let ranges = [range(8, 10), range(4, 5), range(2, 2)];
        let mut bytes = [0xaa; 24];
        let tail = encode_ack(&ranges, n(3), None, &mut bytes).unwrap();
        assert_eq!(tail, &[0xaa; 15]);
        assert_eq!(&bytes[..9], &[2, 10, 3, 2, 2, 1, 1, 0, 0]);
        let counts = AckEcn {
            ect0: n(64),
            ect1: n(1),
            ce: n(0),
        };
        let len = ack_encoded_len(&ranges, n(3), Some(counts)).unwrap();
        let _ = encode_ack(&ranges, n(3), Some(counts), &mut bytes).unwrap();
        let (FrameRef::Ack(frame), tail) = FrameRef::parse(&bytes[..len]).unwrap() else {
            panic!("expected ACK_ECN")
        };
        assert_eq!(frame.ranges().collect::<Vec<_>>(), ranges);
        assert_eq!(frame.ecn(), Some(counts));
        assert!(tail.is_empty());
    }

    #[test]
    fn rejects_invalid_input_without_overwriting_any_byte() {
        let bad = [
            (&[][..], AckEncodeError::EmptyRanges),
            (&[range(5, 4)][..], AckEncodeError::InvalidRange),
            (
                &[range(0, VarInt::MAX + 1)][..],
                AckEncodeError::InvalidRange,
            ),
            (&[range(6, 8), range(3, 5)][..], AckEncodeError::RangeOrder),
            (&[range(6, 8), range(5, 7)][..], AckEncodeError::RangeOrder),
        ];
        let mut bytes = [0xaa; 25];
        for (ranges, error) in bad {
            assert_eq!(
                encode_ack(ranges, VarInt::ZERO, None, &mut bytes),
                Err(error)
            );
            assert_eq!(bytes, [0xaa; 25]);
        }
        let one = [range(VarInt::MAX, VarInt::MAX)];
        let length = ack_encoded_len(&one, VarInt::ZERO, None).unwrap();
        for capacity in 0..length {
            assert_eq!(
                encode_ack(&one, VarInt::ZERO, None, &mut bytes[..capacity]),
                Err(AckEncodeError::BufferTooSmall)
            );
            assert_eq!(bytes, [0xaa; 25]);
        }
        let _ = encode_ack(&one, VarInt::ZERO, None, &mut bytes[..length]).unwrap();
        let (FrameRef::Ack(frame), &[]) = FrameRef::parse(&bytes[..length]).unwrap() else {
            panic!("expected exactly one ACK frame")
        };
        assert_eq!(frame.largest(), VarInt::MAX);
    }
}

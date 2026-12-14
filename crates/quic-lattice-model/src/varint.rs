//! Borrowed QUIC variable-length integer codec (RFC 9000 §16).
//!
//! Encoding uses caller-provided storage. Width is preserved on decoding
//! because some fields require the shortest representation even though QUIC
//! integers in general permit the longer widths.

use core::fmt;

/// Number of bytes used by a QUIC integer, including its width prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VarIntWidth {
    /// 6 data bits.
    One = 0,
    /// 14 data bits.
    Two = 1,
    /// 30 data bits.
    Four = 2,
    /// 62 data bits.
    Eight = 3,
}

impl VarIntWidth {
    /// Encoded size in bytes.
    pub const fn bytes(self) -> usize {
        1 << (self as u8)
    }

    /// Maximum value at this width.
    pub const fn max_value(self) -> u64 {
        (1 << (self.bytes() * 8 - 2)) - 1
    }

    const fn from_prefix(first: u8) -> Self {
        match first >> 6 {
            0 => Self::One,
            1 => Self::Two,
            2 => Self::Four,
            _ => Self::Eight,
        }
    }
}

/// A checked unsigned 62-bit integer used in QUIC fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VarInt(u64);

impl VarInt {
    /// Zero, in numerical rather than wire form.
    pub const ZERO: Self = Self(0);

    /// The largest valid QUIC integer.
    pub const MAX: u64 = VarIntWidth::Eight.max_value();

    /// Validates a numerical value without masking or clamping it.
    pub const fn new(value: u64) -> Option<Self> {
        if value <= Self::MAX {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Returns the numerical value without wire prefix bits.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Smallest valid width for this value.
    pub const fn minimum_width(self) -> VarIntWidth {
        if self.0 <= VarIntWidth::One.max_value() {
            VarIntWidth::One
        } else if self.0 <= VarIntWidth::Two.max_value() {
            VarIntWidth::Two
        } else if self.0 <= VarIntWidth::Four.max_value() {
            VarIntWidth::Four
        } else {
            VarIntWidth::Eight
        }
    }

    /// Reads one integer, returning its encoded width and the untouched suffix.
    /// Callers imposing canonical width must compare it to `minimum_width`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, VarIntWidth, &[u8]), VarIntError> {
        let first = *bytes.first().ok_or(VarIntError::Truncated)?;
        let width = VarIntWidth::from_prefix(first);
        let (prefix, rest) = bytes
            .split_at_checked(width.bytes())
            .ok_or(VarIntError::Truncated)?;
        let mut value = u64::from(first & 0x3f);
        for &byte in &prefix[1..] {
            value = (value << 8) | u64::from(byte);
        }
        Ok((Self(value), width, rest))
    }

    /// Encodes the shortest representation into caller-provided storage.
    /// Returns the unwritten suffix. An error leaves the entire buffer unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<&mut [u8], VarIntError> {
        self.encode_with_width(self.minimum_width(), output)
    }

    /// Encodes using the selected width when the field permits it.
    /// Returns the unwritten suffix. An error leaves the entire buffer unchanged.
    pub fn encode_with_width(
        self,
        width: VarIntWidth,
        output: &mut [u8],
    ) -> Result<&mut [u8], VarIntError> {
        if self.0 > width.max_value() {
            return Err(VarIntError::ValueDoesNotFit);
        }
        let count = width.bytes();
        let (prefix, rest) = output
            .split_at_mut_checked(count)
            .ok_or(VarIntError::ShortOutput)?;
        prefix.copy_from_slice(&self.0.to_be_bytes()[8 - count..]);
        prefix[0] |= (width as u8) << 6;
        Ok(rest)
    }
}

/// A failure to read or encode a complete QUIC integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VarIntError {
    /// Input ends before the advertised width.
    Truncated,
    /// Output does not have enough room for the selected width.
    ShortOutput,
    /// The value would lose bits at the requested width.
    ValueDoesNotFit,
}

impl fmt::Display for VarIntError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => out.write_str("incomplete QUIC integer"),
            Self::ShortOutput => out.write_str("insufficient output space for QUIC integer"),
            Self::ValueDoesNotFit => out.write_str("QUIC integer does not fit the requested width"),
        }
    }
}

impl std::error::Error for VarIntError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc_vectors_and_boundaries_without_touching_following_bytes() {
        let examples: &[(&[u8], u64)] = &[
            (&[0x25], 37),
            (&[0x7b, 0xbd], 15_293),
            (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
            (
                &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
                151_288_809_941_952_652,
            ),
            (&[0x3f], 63),
            (&[0x40, 0x40], 64),
            (&[0x7f, 0xff], 16_383),
            (&[0x80, 0x00, 0x40, 0x00], 16_384),
            (&[0xbf, 0xff, 0xff, 0xff], (1 << 30) - 1),
            (&[0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00], 1 << 30),
            (&[0xff; 8], VarInt::MAX),
        ];
        for &(wire, value) in examples {
            let k = VarInt::new(value).unwrap();
            let mut output = [0xa5; 10];
            let rest = k.encode(&mut output).unwrap();
            assert_eq!(rest, vec![0xa5; 10 - wire.len()]);
            assert_eq!(&output[..wire.len()], wire);
            let (decoded, width, remainder) = VarInt::decode(&output).unwrap();
            assert_eq!((decoded, width), (k, k.minimum_width()));
            assert_eq!(remainder.as_ptr(), output[wire.len()..].as_ptr());
            for n in 0..wire.len() {
                assert_eq!(VarInt::decode(&wire[..n]), Err(VarIntError::Truncated));
            }
        }
        assert!(VarInt::new(1 << 62).is_none());
    }

    #[test]
    fn accepts_non_minimal_fields_and_leaves_failed_output_unchanged() {
        let one = VarInt::new(1).unwrap();
        let mut output = [0xa5; 10];
        one.encode_with_width(VarIntWidth::Eight, &mut output)
            .unwrap();
        let (value, width, tail) = VarInt::decode(&output).unwrap();
        assert_eq!(
            (value, width, tail),
            (one, VarIntWidth::Eight, &[0xa5, 0xa5][..])
        );
        let snapshot = output;
        assert_eq!(
            VarInt::new(64)
                .unwrap()
                .encode_with_width(VarIntWidth::One, &mut output),
            Err(VarIntError::ValueDoesNotFit)
        );
        assert_eq!(
            one.encode_with_width(VarIntWidth::Four, &mut output[..3]),
            Err(VarIntError::ShortOutput)
        );
        assert_eq!(output, snapshot);
    }
}

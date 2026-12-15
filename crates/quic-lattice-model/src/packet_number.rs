use crate::VarInt;
use core::fmt;

/// Packet-number field length from a header whose protection was removed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PacketNumberWidth {
    /// 8 bits on the wire.
    One = 1,
    /// 16 bits on the wire.
    Two = 2,
    /// 24 bits on the wire.
    Three = 3,
    /// 32 bits on the wire.
    Four = 4,
}

impl PacketNumberWidth {
    /// Length of the truncated field in bytes.
    pub const fn bytes(self) -> usize {
        self as usize
    }
}

/// A checked QUIC v1 packet number. It is not encoded as a QUIC VarInt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PacketNumber(VarInt);

impl PacketNumber {
    /// Largest permitted packet number.
    pub const MAX: u64 = VarInt::MAX;

    /// Rejects numbers outside the unsigned 62-bit packet number space.
    pub const fn new(value: u64) -> Option<Self> {
        match VarInt::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// The full packet number.
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Reads the truncated field after header protection is removed. Returns
    /// the candidate packet number and the input suffix without allocation.
    ///
    /// Pass the highest authenticated number in the *same* packet number
    /// space, or `None` if no packet in that space has been authenticated.
    /// The reconstructed number is not itself authenticated; do not advance
    /// the receive state until packet authentication succeeds (RFC 9000 A.3).
    pub fn decode(
        bytes: &[u8],
        width: PacketNumberWidth,
        largest_authenticated: Option<Self>,
    ) -> Result<(Self, &[u8]), PacketNumberError> {
        let (prefix, rest) = bytes
            .split_at_checked(width.bytes())
            .ok_or(PacketNumberError::Truncated)?;
        let low = prefix
            .iter()
            .fold(0, |acc, &byte| (acc << 8) | u64::from(byte));
        let next = largest_authenticated.map_or(0, |n| n.get() + 1);
        let period = 1u64 << (width.bytes() * 8);
        let midpoint = period / 2;
        let aligned = next - next % period;
        let mut candidate = aligned + low;
        // A tie chooses the higher candidate. The signed window in the spec
        // is expressed as two nonnegative differences here.
        if next.saturating_sub(candidate) >= midpoint && candidate <= Self::MAX - period {
            candidate += period;
        } else if candidate.saturating_sub(next) > midpoint && candidate >= period {
            candidate -= period;
        }
        Self::new(candidate)
            .map(|number| (number, rest))
            .ok_or(PacketNumberError::OutOfRange)
    }
}

/// Monotonic send allocation for one QUIC packet-number space.
///
/// Keep one sequence for the space, including across key updates. A number
/// already issued is consumed even if sealing or the transport later fails.
/// ACK validation separately tracks which issued numbers were actually sent.
#[derive(Debug)]
pub struct PacketNumbers {
    next: u64,
}

impl PacketNumbers {
    /// Starts this space at its first packet number.
    pub const fn new() -> Self {
        Self { next: 0 }
    }

    /// The next number, or none when this space is exhausted.
    pub const fn peek(&self) -> Option<PacketNumber> {
        PacketNumber::new(self.next)
    }

    /// Consumes the next number, without wrapping at the protocol maximum.
    pub fn take_next(&mut self) -> Option<PacketNumber> {
        let number = self.peek()?;
        self.next += 1;
        Some(number)
    }
}

impl Default for PacketNumbers {
    fn default() -> Self {
        Self::new()
    }
}

/// A field that cannot yield an in-range packet number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketNumberError {
    /// Input ended before the complete truncated field.
    Truncated,
    /// The reconstructed number is not in the 62-bit space.
    OutOfRange,
}

impl fmt::Display for PacketNumberError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Truncated => "truncated QUIC packet number",
            Self::OutOfRange => "QUIC packet number is outside the 62-bit range",
        })
    }
}

impl std::error::Error for PacketNumberError {}

#[cfg(test)]
mod tests {
    use super::*;
    use PacketNumberWidth::{Four, One, Three, Two};

    fn n(value: u64) -> PacketNumber {
        PacketNumber::new(value).unwrap()
    }

    #[test]
    fn matches_the_rfc_vector_and_leaves_packet_bytes_untouched() {
        let bytes = [0x9b, 0x32, 0xaa, 0xbb];
        let (number, tail) = PacketNumber::decode(&bytes, Two, Some(n(0xa82f30ea))).unwrap();
        assert_eq!(number, n(0xa82f9b32));
        assert_eq!(tail.as_ptr(), bytes[2..].as_ptr());
    }

    #[test]
    fn reconstructs_new_and_reordered_numbers_and_breaks_ties_upward() {
        let result = |low, largest| PacketNumber::decode(&[low], One, largest).unwrap().0;
        assert_eq!(result(0xfe, None), n(0xfe));
        assert_eq!(result(0x02, Some(n(0x00fe))), n(0x0102));
        assert_eq!(result(0xfe, Some(n(0x0100))), n(0x00fe));
        assert_eq!(result(0x80, Some(n(0x00ff))), n(0x0180));
        assert_eq!(result(0x00, Some(n(0x017f))), n(0x0200));
        assert_eq!(
            result(0xff, Some(n(PacketNumber::MAX))),
            n(PacketNumber::MAX)
        );
        assert_eq!(
            PacketNumber::decode(&[0x01], One, Some(n(PacketNumber::MAX))),
            Err(PacketNumberError::OutOfRange)
        );
        assert!(PacketNumber::new(PacketNumber::MAX + 1).is_none());
    }

    #[test]
    fn all_four_widths_preserve_bounds_and_do_not_read_a_partial_field() {
        for width in [One, Two, Three, Four] {
            let input = [0x7f; 4];
            for len in 0..width.bytes() {
                assert_eq!(
                    PacketNumber::decode(&input[..len], width, None),
                    Err(PacketNumberError::Truncated)
                );
            }
            let (number, tail) = PacketNumber::decode(&input, width, None).unwrap();
            assert_eq!(
                number.get(),
                [0x7f, 0x7f7f, 0x7f7f7f, 0x7f7f7f7f][width.bytes() - 1]
            );
            assert_eq!(tail, &input[width.bytes()..]);
        }
    }
}

#[cfg(test)]
mod send_tests {
    use super::*;

    #[test]
    fn application_number_owner_never_wraps_or_reissues() {
        let mut numbers = PacketNumbers::default();
        assert_eq!(numbers.peek().unwrap().get(), 0);
        assert_eq!(numbers.take_next().unwrap().get(), 0);
        assert_eq!(numbers.take_next().unwrap().get(), 1);
        let mut last = PacketNumbers {
            next: PacketNumber::MAX,
        };
        assert_eq!(last.take_next().unwrap().get(), PacketNumber::MAX);
        assert!(last.peek().is_none());
        assert!(last.take_next().is_none());
    }
}

use crate::{PacketNumberSpace, VarInt};

/// Borrowed TLS output at a known absolute CRYPTO offset in one packet-number space.
/// The connection owner keeps the storage live; this view does not copy, allocate,
/// schedule, or let Initial and Handshake bytes alias by offset.
pub struct RetainedCrypto<'a> {
    space: PacketNumberSpace,
    first: VarInt,
    bytes: &'a [u8],
}

impl<'a> RetainedCrypto<'a> {
    /// Bind the whole retained interval, rejecting an unrepresentable end offset.
    pub fn new(space: PacketNumberSpace, first: VarInt, bytes: &'a [u8]) -> Option<Self> {
        let end = first.get().checked_add(u64::try_from(bytes.len()).ok()?)?;
        VarInt::new(end)?;
        Some(Self {
            space,
            first,
            bytes,
        })
    }

    /// The packet-number space that owns these TLS bytes.
    pub const fn space(&self) -> PacketNumberSpace {
        self.space
    }

    /// Borrow an exact nonempty range. Partial or already released ranges are
    /// rejected, rather than silently shortened or read from a different offset.
    pub fn range(&self, offset: VarInt, len: usize) -> Option<&'a [u8]> {
        if len == 0 {
            return None;
        }
        let start = usize::try_from(offset.get().checked_sub(self.first.get())?).ok()?;
        self.bytes.get(start..start.checked_add(len)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_nonzero_offset_ranges_are_borrowed_in_place() {
        let bytes = b"abcdefghij";
        let value = |x| VarInt::new(x).unwrap();
        let data = RetainedCrypto::new(PacketNumberSpace::Handshake, value(101), bytes).unwrap();
        assert_eq!(data.space(), PacketNumberSpace::Handshake);
        let chunk = data.range(value(103), 3).unwrap();
        assert_eq!(chunk, b"cde");
        assert_eq!(chunk.as_ptr(), bytes[2..].as_ptr());
        assert_eq!(data.range(value(110), 1), Some(b"j".as_slice()));
        for (start, width) in [(100, 1), (102, 10), (110, 0), (111, 1), (110, usize::MAX)] {
            assert!(data.range(value(start), width).is_none());
        }
    }

    #[test]
    fn accepts_the_exact_stream_end_but_not_overflow() {
        let start = VarInt::new(VarInt::MAX - 2).unwrap();
        let owner = PacketNumberSpace::Initial;
        let view = RetainedCrypto::new(owner, start, b"xy").unwrap();
        assert_eq!(view.range(start, 2), Some(b"xy".as_slice()));
        assert!(RetainedCrypto::new(owner, start, b"xyz").is_none());
        assert!(RetainedCrypto::new(owner, VarInt::new(VarInt::MAX).unwrap(), b"").is_some());
    }
}

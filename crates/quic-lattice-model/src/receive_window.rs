use core::fmt;

use crate::VarInt;

/// Why a fragment could not be admitted into a QUIC receive window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveWindowError {
    /// The fragment would end beyond the 62-bit byte offset limit.
    Range,
    /// The fragment extends beyond the caller-provided receive window.
    WindowExceeded,
    /// The fragment disagrees with data still in the receive buffer.
    ConflictingOverlap,
}

impl fmt::Display for ReceiveWindowError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Range => "QUIC fragment exceeds the 62-bit stream bound",
            Self::WindowExceeded => "QUIC fragment does not fit the receive window",
            Self::ConflictingOverlap => "QUIC fragment conflicts with buffered data",
        })
    }
}

impl std::error::Error for ReceiveWindowError {}

/// Bounded, allocation-free reassembly of one authenticated QUIC byte flow.
///
/// For CRYPTO, give each encryption level its own instance, and reserve at
/// least 4096 data bytes per receive buffer as required by RFC 9000 §7.5.
/// For an application stream, the caller separately enforces flow control
/// and final size. Only verified packet payloads should reach this model.
/// A fragment that extends past the window is rejected, even if it is sparse.
pub struct ReceiveWindow<'a> {
    bytes: &'a mut [u8],
    occupied: &'a mut [u8],
    next: u64,
    capacity: u64,
}

impl<'a> ReceiveWindow<'a> {
    /// Starts at offset zero. Requires space for at least one data byte and
    /// one presence bit per data byte; those presence bits are cleared here.
    pub fn new(bytes: &'a mut [u8], occupied: &'a mut [u8]) -> Option<Self> {
        let capacity = u64::try_from(bytes.len()).ok()?;
        if capacity == 0 || capacity > VarInt::MAX {
            return None;
        }
        let occupied = occupied.get_mut(..bytes.len().div_ceil(8))?;
        occupied.fill(0);
        Some(Self {
            bytes,
            occupied,
            next: 0,
            capacity,
        })
    }

    /// Maximum distance in bytes from the next application read offset.
    pub const fn capacity(&self) -> usize {
        self.bytes.len()
    }

    /// Absolute offset of the next byte to deliver.
    pub fn next_offset(&self) -> VarInt {
        VarInt::new(self.next).expect("only valid byte ranges can be buffered")
    }

    /// Inserts a fragment and returns the count of newly buffered bytes.
    ///
    /// Bytes already delivered are ignored. Matching overlaps are idempotent.
    /// Any error leaves all buffered bytes and the delivery offset unchanged.
    pub fn insert(&mut self, offset: VarInt, data: &[u8]) -> Result<usize, ReceiveWindowError> {
        let start = offset.get();
        let size = u64::try_from(data.len()).map_err(|_| ReceiveWindowError::Range)?;
        if size > VarInt::MAX - start {
            return Err(ReceiveWindowError::Range);
        }
        let end = start + size;
        if data.is_empty() || end <= self.next {
            return Ok(0);
        }
        if end - self.next > self.capacity {
            return Err(ReceiveWindowError::WindowExceeded);
        }
        let kept_start = start.max(self.next);
        let clipped = (kept_start - start) as usize; // no more than data.len()
        let input = &data[clipped..];
        let first = (kept_start % self.capacity) as usize;
        let capacity = self.capacity();
        let slots = || (first..capacity).chain(0..first).take(input.len());
        for (slot, &byte) in slots().zip(input) {
            if self.contains(slot) && byte != self.bytes[slot] {
                return Err(ReceiveWindowError::ConflictingOverlap);
            }
        }
        let mut added = 0;
        for (slot, &byte) in slots().zip(input) {
            if !self.contains(slot) {
                self.bytes[slot] = byte;
                self.occupied[slot / 8] |= Self::mask(slot);
                added += 1;
            }
        }
        Ok(added)
    }

    /// Borrows the next contiguous region without copying. A gap or ring
    /// boundary ends the borrow; consume bytes to advance the receive offset.
    pub fn front(&self) -> &[u8] {
        let first = (self.next % self.capacity) as usize;
        let count = (first..self.capacity())
            .take_while(|&slot| self.contains(slot))
            .count();
        &self.bytes[first..first + count]
    }

    /// Advances through bytes at the front of the current contiguous region.
    /// Returns false without changing anything if the count crosses a gap or wrap.
    pub fn consume(&mut self, amount: usize) -> bool {
        let first = (self.next % self.capacity) as usize;
        let Some(end) = first
            .checked_add(amount)
            .filter(|&end| end <= self.capacity())
        else {
            return false;
        };
        if !(first..end).all(|slot| self.contains(slot)) {
            return false;
        }
        for slot in first..end {
            self.occupied[slot / 8] &= !Self::mask(slot);
        }
        self.next += amount as u64;
        true
    }

    /// Delivers the contiguous bytes from the next offset, stopping at the
    /// first gap or when `output` is filled. Leaves the unused suffix intact.
    pub fn read(&mut self, output: &mut [u8]) -> usize {
        let capacity = self.capacity();
        let first = (self.next % self.capacity) as usize;
        let mut count = 0;
        for (slot, out) in (first..capacity).chain(0..first).zip(output) {
            if !self.contains(slot) {
                break;
            }
            *out = self.bytes[slot];
            self.occupied[slot / 8] &= !Self::mask(slot);
            count += 1;
        }
        self.next += count as u64;
        count
    }

    fn contains(&self, slot: usize) -> bool {
        self.occupied[slot / 8] & Self::mask(slot) != 0
    }

    fn mask(slot: usize) -> u8 {
        1 << (slot % 8)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(value: u64) -> VarInt {
        VarInt::new(value).unwrap()
    }

    #[test]
    fn buffers_rfc_minimum_with_bytes_arriving_in_reverse() {
        let mut bytes = [0; 4096];
        let mut occupied = [0xff; 512];
        let mut buffer = ReceiveWindow::new(&mut bytes, &mut occupied).unwrap();
        assert_eq!(buffer.capacity(), 4096);
        for i in (0..4096u64).rev() {
            assert_eq!(buffer.insert(at(i), &[(i % 251) as u8]), Ok(1));
        }
        let mut result = [0; 4096];
        assert_eq!(buffer.read(&mut result), 4096);
        assert!(
            result
                .iter()
                .copied()
                .eq((0..4096).map(|i| (i % 251) as u8))
        );
        assert_eq!(buffer.next_offset(), at(4096));
        assert_eq!(buffer.read(&mut result), 0);
    }

    #[test]
    fn gaps_wrap_and_overlapping_retransmissions_do_not_duplicate_bytes() {
        let mut bytes = [0; 5];
        let mut occupied = [0xff; 1];
        let mut buffer = ReceiveWindow::new(&mut bytes, &mut occupied).unwrap();
        let mut out = [0xcc; 8];
        assert_eq!(buffer.insert(at(2), b"cd"), Ok(2));
        assert_eq!(buffer.read(&mut out), 0);
        assert_eq!(out, [0xcc; 8]);
        assert_eq!(buffer.insert(at(0), b"abc"), Ok(2));
        assert_eq!(buffer.read(&mut out[..3]), 3);
        assert_eq!(&out[..3], b"abc");
        assert_eq!(buffer.insert(at(2), b"cdefgh"), Ok(4));
        assert_eq!(buffer.insert(at(0), b"abc"), Ok(0));
        assert_eq!(buffer.read(&mut out), 5);
        assert_eq!(&out[..5], b"defgh");
        assert_eq!(out[5], 0xcc);
        assert_eq!(buffer.next_offset(), at(8));
    }

    #[test]
    fn failed_insertions_are_atomic() {
        let mut bytes = [0; 8];
        let mut occupied = [0; 1];
        let mut buffer = ReceiveWindow::new(&mut bytes, &mut occupied).unwrap();
        assert_eq!(buffer.insert(at(3), b"def"), Ok(3));
        assert_eq!(
            buffer.insert(at(0), b"abcX"),
            Err(ReceiveWindowError::ConflictingOverlap)
        );
        assert_eq!(
            buffer.insert(at(7), b"hi"),
            Err(ReceiveWindowError::WindowExceeded)
        );
        assert_eq!(
            buffer.insert(at(VarInt::MAX), b"x"),
            Err(ReceiveWindowError::Range)
        );
        let mut out = [0; 8];
        assert_eq!(buffer.read(&mut out), 0);
        assert_eq!(buffer.insert(at(0), b"abc"), Ok(3));
        assert_eq!(buffer.read(&mut out), 6);
        assert_eq!(&out[..6], b"abcdef");
    }

    #[test]
    fn validates_storage_and_empty_frames_need_no_capacity() {
        let mut bytes = [0; 9];
        assert!(ReceiveWindow::new(&mut bytes, &mut [0]).is_none());
        assert!(ReceiveWindow::new(&mut [], &mut [0]).is_none());
        let mut marks = [0; 2];
        let mut buffer = ReceiveWindow::new(&mut bytes, &mut marks).unwrap();
        assert_eq!(buffer.insert(at(VarInt::MAX), b""), Ok(0));
        assert_eq!(buffer.next_offset(), at(0));
    }
}

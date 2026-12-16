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

/// Storage for a receive window. Both slices must have stable lengths and
/// retain their contents for the lifetime of the storage value. The bitmap
/// is independent of the byte data and may be cleared or modified by the window.
pub trait ReceiveWindowStorage {
    /// Data bytes followed by a bitmap of at least one bit per byte.
    fn buffers(&self) -> (&[u8], &[u8]);
    /// Exclusive access to the same data and bitmap.
    fn buffers_mut(&mut self) -> (&mut [u8], &mut [u8]);
}

impl ReceiveWindowStorage for (&mut [u8], &mut [u8]) {
    fn buffers(&self) -> (&[u8], &[u8]) {
        (self.0, self.1)
    }

    fn buffers_mut(&mut self) -> (&mut [u8], &mut [u8]) {
        (self.0, self.1)
    }
}

/// Splits one caller-owned block into byte data and its presence bitmap.
/// The block can be an exclusive pool lease; no part borrows the owner itself.
pub struct ContiguousReceiveStorage<B> {
    block: B,
    data_len: usize,
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> ContiguousReceiveStorage<B> {
    /// Reserves exactly `data_len` bytes and the necessary bitmap in the block.
    /// No bytes are modified; a too-small block remains unmodified on drop.
    pub fn new(block: B, data_len: usize) -> Option<Self> {
        let needed = data_len.checked_add(data_len.div_ceil(8))?;
        (data_len > 0 && block.as_ref().len() >= needed).then_some(Self { block, data_len })
    }
}

impl<B: AsRef<[u8]> + AsMut<[u8]>> ReceiveWindowStorage for ContiguousReceiveStorage<B> {
    fn buffers(&self) -> (&[u8], &[u8]) {
        let (data, rest) = self.block.as_ref().split_at(self.data_len);
        (data, &rest[..self.data_len.div_ceil(8)])
    }

    fn buffers_mut(&mut self) -> (&mut [u8], &mut [u8]) {
        let (data, rest) = self.block.as_mut().split_at_mut(self.data_len);
        (data, &mut rest[..self.data_len.div_ceil(8)])
    }
}

/// Borrowed receive window for caller-supplied data and bitmap slices.
pub type ReceiveWindow<'a> = BufferedReceiveWindow<(&'a mut [u8], &'a mut [u8])>;

/// Bounded, allocation-free reassembly of one authenticated QUIC byte flow.
///
/// For CRYPTO, give each encryption level its own instance, and reserve at
/// least 4096 data bytes per receive buffer as required by RFC 9000 §7.5.
/// For an application stream, the caller separately enforces flow control
/// and final size. Only verified packet payloads should reach this model.
/// A fragment that extends past the window is rejected, even if it is sparse.
pub struct BufferedReceiveWindow<S> {
    storage: S,
    next: u64,
    capacity: u64,
}

impl<'a> ReceiveWindow<'a> {
    /// Starts at offset zero with a separate borrowed presence bitmap.
    pub fn new(bytes: &'a mut [u8], occupied: &'a mut [u8]) -> Option<Self> {
        Self::with_storage((bytes, occupied))
    }
}

impl<S: ReceiveWindowStorage> BufferedReceiveWindow<S> {
    /// Starts at offset zero and clears only the required presence bits.
    pub fn with_storage(mut storage: S) -> Option<Self> {
        let (bytes, occupied) = storage.buffers_mut();
        let capacity = u64::try_from(bytes.len()).ok()?;
        if capacity == 0 || capacity > VarInt::MAX {
            return None;
        }
        occupied.get_mut(..bytes.len().div_ceil(8))?.fill(0);
        Some(Self {
            storage,
            next: 0,
            capacity,
        })
    }

    /// Maximum distance in bytes from the next application read offset.
    pub const fn capacity(&self) -> usize {
        self.capacity as usize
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
        let (bytes, occupied) = self.storage.buffers_mut();
        for (slot, &byte) in slots().zip(input) {
            if Self::contains(occupied, slot) && byte != bytes[slot] {
                return Err(ReceiveWindowError::ConflictingOverlap);
            }
        }
        let mut added = 0;
        for (slot, &byte) in slots().zip(input) {
            if !Self::contains(occupied, slot) {
                bytes[slot] = byte;
                occupied[slot / 8] |= Self::mask(slot);
                added += 1;
            }
        }
        Ok(added)
    }

    /// Borrows the next contiguous region without copying. A gap or ring
    /// boundary ends the borrow; consume bytes to advance the receive offset.
    pub fn front(&self) -> &[u8] {
        let first = (self.next % self.capacity) as usize;
        let (bytes, occupied) = self.storage.buffers();
        let count = (first..self.capacity())
            .take_while(|&slot| Self::contains(occupied, slot))
            .count();
        &bytes[first..first + count]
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
        let (_, occupied) = self.storage.buffers_mut();
        if !(first..end).all(|slot| Self::contains(occupied, slot)) {
            return false;
        }
        for slot in first..end {
            occupied[slot / 8] &= !Self::mask(slot);
        }
        self.next += amount as u64;
        true
    }

    /// Delivers the contiguous bytes from the next offset, stopping at the
    /// first gap or when `output` is filled. Leaves the unused suffix intact.
    pub fn read(&mut self, output: &mut [u8]) -> usize {
        let capacity = self.capacity();
        let first = (self.next % self.capacity) as usize;
        let (bytes, occupied) = self.storage.buffers_mut();
        let mut count = 0;
        for (slot, out) in (first..capacity).chain(0..first).zip(output) {
            if !Self::contains(occupied, slot) {
                break;
            }
            *out = bytes[slot];
            occupied[slot / 8] &= !Self::mask(slot);
            count += 1;
        }
        self.next += count as u64;
        count
    }

    fn contains(occupied: &[u8], slot: usize) -> bool {
        occupied[slot / 8] & Self::mask(slot) != 0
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
    fn contiguous_owner_retains_ring_and_bounds_the_bitmap() {
        let block = [0xff; 11];
        assert!(ContiguousReceiveStorage::new([0; 8], 8).is_none());
        assert!(ContiguousReceiveStorage::new([0; 1], usize::MAX).is_none());
        let storage = ContiguousReceiveStorage::new(block, 8).unwrap();
        let mut window = BufferedReceiveWindow::with_storage(storage).unwrap();
        assert_eq!(window.capacity(), 8);
        assert!(window.front().is_empty());
        assert_eq!(
            window.storage.block[9..],
            [0xff, 0xff],
            "only the bitmap is cleared"
        );
        assert_eq!(window.insert(at(4), b"efgh"), Ok(4));
        assert_eq!(window.front(), b"");
        assert_eq!(window.insert(at(0), b"abcdef"), Ok(4));
        assert_eq!(window.front(), b"abcdefgh");
        assert!(window.consume(5));
        assert_eq!(window.insert(at(7), b"hijklm"), Ok(5));
        let mut output = [0; 8];
        assert_eq!(window.read(&mut output), 8);
        assert_eq!(&output, b"fghijklm");
        assert_eq!(window.next_offset(), at(13));
        assert_eq!(window.storage.block[9..], [0xff, 0xff]);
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

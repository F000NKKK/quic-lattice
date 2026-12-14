use crate::PacketNumber;

/// One inclusive packet-number range, scoped to a single packet number space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckRange {
    /// Lowest acknowledged packet number in this range.
    pub smallest: u64,
    /// Highest acknowledged packet number in this range.
    pub largest: u64,
}

/// Result of admitting an authenticated packet number into an ACK history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckAdmission {
    /// The packet number was not previously retained and is now tracked.
    New,
    /// The packet number is already in a retained range.
    Duplicate,
    /// The number is below the retained history or cannot be retained.
    TooOld,
}

/// Bounded, allocation-free reception history for a single packet number space.
///
/// Present only packets after successful authentication. Use a separate
/// history for Initial, Handshake and Application Data. This type does not
/// authenticate packets or decide when to send ACKs. If a disjoint range
/// does not fit, the oldest range is forgotten and old numbers are rejected
/// permanently, as permitted by the range retention rules in RFC 9000 §13.2.3.
#[derive(Clone, Debug)]
pub struct AckHistory<const N: usize = 32> {
    ranges: [AckRange; N],
    len: usize,
    discarded_through: Option<u64>,
}

impl<const N: usize> AckHistory<N> {
    /// Creates an empty history. The range capacity must be nonzero.
    ///
    /// An instantiation with zero capacity fails constant evaluation.
    pub const fn new() -> Self {
        const { assert!(N > 0, "ACK history capacity must be nonzero") };
        Self {
            ranges: [AckRange {
                smallest: 0,
                largest: 0,
            }; N],
            len: 0,
            discarded_through: None,
        }
    }

    /// Retained ACK ranges ordered from highest to lowest, ready for encoding.
    pub fn ranges(&self) -> &[AckRange] {
        &self.ranges[..self.len]
    }

    /// Inclusive retirement watermark, when the capacity caused retirement.
    pub const fn discarded_through(&self) -> Option<u64> {
        self.discarded_through
    }

    /// Adds an authenticated packet number and merges any adjacent ranges.
    pub fn record(&mut self, packet: PacketNumber) -> AckAdmission {
        let number = packet.get();
        if self.discarded_through.is_some_and(|floor| number <= floor) {
            return AckAdmission::TooOld;
        }

        let ranges = self.ranges();
        let lower = ranges.partition_point(|range| range.smallest > number);
        if ranges
            .get(lower)
            .is_some_and(|range| number <= range.largest)
        {
            return AckAdmission::Duplicate;
        }
        let touches_upper = lower > 0 && ranges[lower - 1].smallest - number == 1;
        let touches_lower = ranges
            .get(lower)
            .is_some_and(|range| number - range.largest == 1);

        match (touches_upper, touches_lower) {
            (true, true) => {
                self.ranges[lower - 1].smallest = self.ranges[lower].smallest;
                self.ranges.copy_within(lower + 1..self.len, lower);
                self.len -= 1;
            }
            (true, false) => self.ranges[lower - 1].smallest = number,
            (false, true) => self.ranges[lower].largest = number,
            (false, false) => {
                if self.len == N {
                    if lower == N {
                        self.discarded_through = Some(number);
                        return AckAdmission::TooOld;
                    }
                    self.len -= 1;
                    self.discarded_through = Some(self.ranges[self.len].largest);
                }
                self.ranges.copy_within(lower..self.len, lower + 1);
                self.ranges[lower] = AckRange {
                    smallest: number,
                    largest: number,
                };
                self.len += 1;
            }
        }
        AckAdmission::New
    }
}

impl<const N: usize> Default for AckHistory<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(value: u64) -> PacketNumber {
        PacketNumber::new(value).unwrap()
    }

    fn range(smallest: u64, largest: u64) -> AckRange {
        AckRange { smallest, largest }
    }

    #[test]
    fn merges_out_of_order_packets_without_losing_gaps() {
        let mut history = AckHistory::<4>::new();
        for packet in [9, 3, 5, 6, 8, 4] {
            assert_eq!(history.record(n(packet)), AckAdmission::New);
        }
        assert_eq!(history.ranges(), [range(8, 9), range(3, 6)]);
        assert_eq!(history.record(n(4)), AckAdmission::Duplicate);
        assert_eq!(history.record(n(7)), AckAdmission::New);
        assert_eq!(history.ranges(), [range(3, 9)]);
        assert_eq!(history.discarded_through(), None);
    }

    #[test]
    fn drops_old_ranges_without_reaccepting_old_packets() {
        let mut history = AckHistory::<2>::new();
        for packet in [8, 4, 12] {
            assert_eq!(history.record(n(packet)), AckAdmission::New);
        }
        assert_eq!(history.ranges(), [range(12, 12), range(8, 8)]);
        assert_eq!(history.discarded_through(), Some(4));
        assert_eq!(history.record(n(4)), AckAdmission::TooOld);
        assert_eq!(history.record(n(6)), AckAdmission::TooOld);
        assert_eq!(history.discarded_through(), Some(6));
        assert_eq!(history.record(n(7)), AckAdmission::New);
        assert_eq!(history.ranges(), [range(12, 12), range(7, 8)]);
        assert_eq!(history.record(n(6)), AckAdmission::TooOld);
    }

    #[test]
    fn handles_packet_zero_and_the_largest_62_bit_number() {
        let max = PacketNumber::MAX;
        let mut history = AckHistory::<1>::new();
        assert_eq!(history.record(n(max)), AckAdmission::New);
        assert_eq!(history.record(n(max - 1)), AckAdmission::New);
        assert_eq!(history.record(n(max)), AckAdmission::Duplicate);
        assert_eq!(history.record(n(0)), AckAdmission::TooOld);
        assert_eq!(history.ranges(), [range(max - 1, max)]);
        assert_eq!(history.discarded_through(), Some(0));

        let mut history = AckHistory::<1>::new();
        for packet in [1, 0, 2] {
            assert_eq!(history.record(n(packet)), AckAdmission::New);
        }
        assert_eq!(history.ranges(), [range(0, 2)]);
    }

    #[test]
    fn retains_each_of_many_reordered_packets_exactly_once() {
        let mut history = AckHistory::<64>::new();
        for i in 0..127 {
            let packet = n((i * 43) % 127);
            assert_eq!(history.record(packet), AckAdmission::New);
            assert_eq!(history.record(packet), AckAdmission::Duplicate);
        }
        assert_eq!(history.ranges(), [range(0, 126)]);
        assert_eq!(history.discarded_through(), None);
    }
}

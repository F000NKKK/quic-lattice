use quic_lattice_model::{AckRange, VarInt};

use crate::frame::{FrameError, field};

fn from_length(largest: u64, length: VarInt) -> Result<AckRange, FrameError> {
    let smallest = largest
        .checked_sub(length.get())
        .ok_or(FrameError::AckRange)?;
    Ok(AckRange { smallest, largest })
}

/// Cumulative Explicit Congestion Notification counters, scoped to one packet space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckEcn {
    /// Peer reports this many packets marked ECT(0).
    pub ect0: VarInt,
    /// Peer reports this many packets marked ECT(1).
    pub ect1: VarInt,
    /// Peer reports this many packets marked Congestion Experienced.
    pub ce: VarInt,
}

/// Structurally validated ACK or ACK_ECN frame (RFC 9000 §19.3).
///
/// Ranges borrow the packet and are visited in descending order. These data
/// do not authenticate the sender or prove that acknowledged packets were
/// sent. The transport must apply those checks separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckFrameRef<'a> {
    delay: VarInt,
    first: AckRange,
    additional: &'a [u8],
    count: usize,
    ecn: Option<AckEcn>,
}

impl<'a> AckFrameRef<'a> {
    pub(crate) fn parse(bytes: &'a [u8], has_ecn: bool) -> Result<(Self, &'a [u8]), FrameError> {
        let (largest, rest) = field(bytes)?;
        let (delay, rest) = field(rest)?;
        let (count, rest) = field(rest)?;
        let (first_length, start) = field(rest)?;
        let first = from_length(largest.get(), first_length)?;

        let count = usize::try_from(count.get()).map_err(|_| FrameError::Truncated)?;
        // Each additional range costs at least two bytes. Never loop based
        // solely on a potentially huge length from the wire.
        if count > start.len() / 2 {
            return Err(FrameError::Truncated);
        }
        let mut tail = start;
        let mut previous = first;
        for _ in 0..count {
            (previous, tail) = additional_range(previous, tail)?;
        }
        let additional = &start[..start.len() - tail.len()];
        let ecn = if has_ecn {
            let (ect0, rest) = field(tail)?;
            let (ect1, rest) = field(rest)?;
            let (ce, rest) = field(rest)?;
            tail = rest;
            Some(AckEcn { ect0, ect1, ce })
        } else {
            None
        };
        Ok((
            Self {
                delay,
                first,
                additional,
                count,
                ecn,
            },
            tail,
        ))
    }

    /// The largest packet number reported as acknowledged.
    pub const fn largest(self) -> u64 {
        self.first.largest
    }

    /// Wire-encoded delay. The negotiated exponent is not applied here.
    pub const fn delay(self) -> VarInt {
        self.delay
    }

    /// ECN feedback when present.
    pub const fn ecn(self) -> Option<AckEcn> {
        self.ecn
    }

    /// Visits the validated inclusive ranges in descending packet-number order.
    /// Cloning the cursor keeps its position and borrows the same bytes.
    /// No memory is allocated for the ranges.
    pub fn ranges(self) -> impl ExactSizeIterator<Item = AckRange> + Clone + 'a {
        AckRanges {
            next: Some(self.first),
            encoded: self.additional,
            remaining: self.count + 1,
        }
    }
}

fn additional_range(previous: AckRange, bytes: &[u8]) -> Result<(AckRange, &[u8]), FrameError> {
    let (gap, rest) = field(bytes)?;
    let (length, rest) = field(rest)?;
    let largest = previous
        .smallest
        .checked_sub(gap.get() + 2)
        .ok_or(FrameError::AckRange)?;
    Ok((from_length(largest, length)?, rest))
}

#[derive(Clone)]
struct AckRanges<'a> {
    next: Option<AckRange>,
    encoded: &'a [u8],
    remaining: usize,
}

impl Iterator for AckRanges<'_> {
    type Item = AckRange;

    fn next(&mut self) -> Option<Self::Item> {
        let current = self.next.take()?;
        self.remaining -= 1;
        if self.remaining != 0 {
            // All pairs were validated up front and the underlying slice
            // cannot change while the iterator holds it.
            if let Ok((next, rest)) = additional_range(current, self.encoded) {
                self.next = Some(next);
                self.encoded = rest;
            } else {
                self.remaining = 0;
            }
        }
        Some(current)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for AckRanges<'_> {}
impl core::iter::FusedIterator for AckRanges<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FrameRef;

    fn n(value: u64) -> VarInt {
        VarInt::new(value).unwrap()
    }

    #[test]
    fn applies_two_ranges_to_the_journal_directly_from_packet_bytes() {
        use std::time::Duration;

        use quic_lattice_model::{PacketNumber, RttSample, SentPacket, SentPackets};

        let bytes = [2, 8, 0, 1, 1, 2, 1, 1];
        let (FrameRef::Ack(ack), rest) = FrameRef::parse(&bytes).unwrap() else {
            panic!("expected ACK")
        };
        let mut sent = SentPackets::new(9);
        for value in 0..=8 {
            let packet = SentPacket {
                number: PacketNumber::new(value).unwrap(),
                sent_at: Duration::from_nanos(value),
            };
            if value == 3 {
                sent.record_ack_eliciting_send(packet).unwrap();
            } else {
                sent.record_send(packet, true).unwrap();
            }
        }
        let mut expected = [2, 3, 7, 8].into_iter();
        let evidence = sent
            .apply_ack_with_evidence(ack.ranges(), |packet| {
                assert_eq!(Some(packet.number.get()), expected.next());
            })
            .unwrap();
        assert_eq!(expected.next(), None);
        let sample = RttSample::from_ack(
            Duration::from_nanos(10),
            evidence.largest_newly_acked.map(|p| p.sent_at),
            evidence.newly_acked_ack_eliciting,
        )
        .unwrap();
        assert_eq!(
            sample.elapsed(),
            Duration::from_nanos(2),
            "use packet eight's time, not packet three's"
        );
        assert!(
            sent.outstanding()
                .map(|p| p.number.get())
                .eq([0, 1, 4, 5, 6])
        );
        assert_eq!(FrameRef::parse(rest), Ok((FrameRef::Ping, &[][..])));
        let repeated = sent
            .apply_ack_with_evidence(ack.ranges(), |_| panic!("duplicate ACK"))
            .unwrap();
        assert_eq!(repeated.largest_newly_acked, None);
        assert!(!repeated.newly_acked_ack_eliciting);
    }

    #[test]
    fn reports_three_inclusive_ranges_and_preserves_a_following_frame() {
        let bytes = [2, 10, 3, 2, 2, 1, 1, 0, 0, 1];
        let (FrameRef::Ack(ack), rest) = FrameRef::parse(&bytes).unwrap() else {
            panic!("expected ACK")
        };
        assert_eq!(ack.largest(), 10);
        assert_eq!(ack.delay(), n(3));
        assert_eq!(ack.ecn(), None);
        let mut ranges = ack.ranges();
        assert_eq!(ranges.len(), 3);
        assert_eq!(
            ranges.next(),
            Some(AckRange {
                smallest: 8,
                largest: 10
            })
        );
        assert_eq!(ranges.len(), 2);
        assert_eq!(
            ranges.next(),
            Some(AckRange {
                smallest: 4,
                largest: 5
            })
        );
        assert_eq!(
            ranges.next(),
            Some(AckRange {
                smallest: 2,
                largest: 2
            })
        );
        assert_eq!(ranges.next(), None);
        assert_eq!(FrameRef::parse(rest), Ok((FrameRef::Ping, &[][..])));
    }

    #[test]
    fn requires_all_ecn_counters_and_does_not_decode_delay_units() {
        let bytes = [3, 0, 0x40, 4, 0, 0, 7, 9, 2];
        for i in 0..bytes.len() {
            assert_eq!(FrameRef::parse(&bytes[..i]), Err(FrameError::Truncated));
        }
        let (FrameRef::Ack(ack), rest) = FrameRef::parse(&bytes).unwrap() else {
            panic!("expected ACK_ECN")
        };
        assert_eq!(ack.delay(), n(4));
        assert_eq!(
            ack.ecn(),
            Some(AckEcn {
                ect0: n(7),
                ect1: n(9),
                ce: n(2)
            })
        );
        assert!(rest.is_empty());
    }

    #[test]
    fn rejects_underflow_and_does_not_iterate_an_unbacked_range_count() {
        for bytes in [
            &[2, 0, 0, 0, 1][..],
            &[2, 1, 0, 1, 0, 0, 0][..],
            &[2, 3, 0, 1, 0, 0, 2][..],
        ] {
            assert_eq!(FrameRef::parse(bytes), Err(FrameError::AckRange));
        }
        let mut unbacked = [0xff; 12];
        unbacked[..3].copy_from_slice(&[2, 1, 0]);
        unbacked[11] = 0;
        assert_eq!(FrameRef::parse(&unbacked), Err(FrameError::Truncated));
    }
}

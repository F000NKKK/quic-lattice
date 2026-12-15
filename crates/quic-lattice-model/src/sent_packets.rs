//! Bounded in-flight packet journal for one QUIC packet number space.

use core::time::Duration;

use crate::{AckRange, LossAssessment, LossThresholds, PacketNumber};

/// The metadata retained for an in-flight packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SentPacket {
    /// Packet number in this journal's number space.
    pub number: PacketNumber,
    /// Send time measured from the driver's monotonic epoch.
    pub sent_at: Duration,
}

/// A send cannot be recorded without exceeding the journal's invariants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordSendError {
    /// No more in-flight records fit; resolve existing records before sending.
    Full,
    /// Packet numbers must increase and send timestamps must not decrease.
    OutOfOrder,
}

/// Acknowledgment ranges cannot be applied to this journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyAckError {
    /// No ranges, reversed endpoints, or overlapping/out-of-order ranges.
    InvalidRanges,
    /// The largest number exceeds the last recorded send in this space.
    BeyondLastSend,
}

/// Newly acknowledged send metadata for an authenticated ACK frame.
///
/// The driver must still filter by path before using the metadata for RTT.
/// A largest number not retained in the in-flight journal cannot supply
/// a timestamp here (including ACK-only packets or already declared loss).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AckEvidence {
    /// Metadata only if this ACK's largest number was newly acknowledged
    /// and still in the journal. Never falls back to a smaller number.
    pub largest_newly_acked: Option<SentPacket>,
    /// At least one newly acknowledged record was recorded as ack-eliciting.
    pub newly_acked_ack_eliciting: bool,
}

#[derive(Debug)]
struct Outstanding {
    packet: SentPacket,
    ack_eliciting: bool,
    // Temporary selection bit for reconciling descending ACK ranges with
    // ascending notifications, without another allocation or a reversed copy.
    acked: bool,
}

#[derive(Debug, Default)]
struct ProbeFlight {
    last_send: Option<Duration>,
    count: usize,
}

impl ProbeFlight {
    fn record(&mut self, packet: SentPacket) {
        self.last_send = Some(packet.sent_at);
        self.count += 1;
    }

    fn remove(&mut self, entry: &Outstanding) {
        if entry.ack_eliciting {
            self.count -= 1;
            if self.count == 0 {
                self.last_send = None;
            }
        }
    }
}

/// A caller-sized journal. Keep one per Initial, Handshake and Application
/// Data packet number space. This stores metadata only, never packet bytes.
#[derive(Debug)]
pub struct SentPackets {
    capacity: usize,
    outstanding: Vec<Outstanding>,
    last_sent: Option<SentPacket>,
    largest_acked: Option<PacketNumber>,
    probe_flight: ProbeFlight,
}

impl SentPackets {
    /// Reserves space once for up to `capacity` outstanding records.
    /// Capacity is local configuration, not a value supplied by the peer.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            outstanding: Vec::with_capacity(capacity),
            last_sent: None,
            largest_acked: None,
            probe_flight: ProbeFlight::default(),
        }
    }

    /// Retained in-flight packets in increasing packet-number order.
    pub fn outstanding(&self) -> impl ExactSizeIterator<Item = &SentPacket> + '_ {
        self.outstanding.iter().map(|entry| &entry.packet)
    }

    /// Highest validated acknowledgment applied in this number space.
    pub const fn largest_acked(&self) -> Option<PacketNumber> {
        self.largest_acked
    }

    /// Latest ack-eliciting send time, while any ack-eliciting packet
    /// remains outstanding. This can be the time of an already acknowledged
    /// send; older outstanding packets must not move the PTO anchor backward.
    /// No time is returned for a journal containing only non-eliciting packets.
    pub const fn last_ack_eliciting_send(&self) -> Option<Duration> {
        self.probe_flight.last_send
    }

    /// Whether a new in-flight send fits. Check before committing a send.
    pub fn can_record_in_flight(&self) -> bool {
        self.outstanding.len() < self.capacity
    }

    /// Records a send. Even packets not in flight must update the send
    /// watermark, but they take no journal space. Failures change nothing.
    ///
    /// For an explicitly ack-eliciting packet, use
    /// [Self::record_ack_eliciting_send] to retain its RTT eligibility.
    pub fn record_send(
        &mut self,
        packet: SentPacket,
        in_flight: bool,
    ) -> Result<(), RecordSendError> {
        self.record(packet, in_flight, false)
    }

    /// Records a packet that requests an ACK. Such packets are always
    /// in flight and use one journal entry.
    pub fn record_ack_eliciting_send(&mut self, packet: SentPacket) -> Result<(), RecordSendError> {
        self.record(packet, true, true)
    }

    fn record(
        &mut self,
        packet: SentPacket,
        in_flight: bool,
        ack_eliciting: bool,
    ) -> Result<(), RecordSendError> {
        if self
            .last_sent
            .is_some_and(|last| packet.number <= last.number || packet.sent_at < last.sent_at)
        {
            return Err(RecordSendError::OutOfOrder);
        }
        if in_flight {
            if !self.can_record_in_flight() {
                return Err(RecordSendError::Full);
            }
            self.outstanding.push(Outstanding {
                packet,
                ack_eliciting,
                acked: false,
            });
            if ack_eliciting {
                self.probe_flight.record(packet);
            }
        }
        self.last_sent = Some(packet);
        Ok(())
    }

    /// Applies authenticated ACK ranges, largest first, from this space.
    /// The driver must first check the ranges acknowledge only issued
    /// numbers, including any skipped numbers below the send watermark.
    /// This journal does not retain all issued numbers or authenticate ACKs.
    ///
    /// Reports each newly acknowledged outstanding packet exactly once,
    /// in ascending order. Call this before detecting losses for that ACK.
    pub fn apply_validated_ack(
        &mut self,
        ranges: &[AckRange],
        on_acked: impl FnMut(SentPacket),
    ) -> Result<(), ApplyAckError> {
        self.apply_validated_ack_iter(ranges.iter().copied(), on_acked)
    }

    /// Applies a borrowed cursor over authenticated, validated ACK ranges
    /// in descending order. See [Self::apply_validated_ack] for the driver's
    /// preconditions and callback order.
    ///
    /// The cursor and its clone must yield the same remaining range sequence.
    /// The first pass checks the full range shape before changing any state.
    /// The second pass merges the ranges and the journal in descending order,
    /// without buffering ranges. Notifications remain in ascending order.
    pub fn apply_validated_ack_iter(
        &mut self,
        ranges: impl Iterator<Item = AckRange> + Clone,
        on_acked: impl FnMut(SentPacket),
    ) -> Result<(), ApplyAckError> {
        self.apply_ack_with_evidence(ranges, on_acked).map(|_| ())
    }

    /// Applies a borrowed cursor like [Self::apply_validated_ack_iter] and
    /// returns exactly this ACK frame's newly acknowledged RTT evidence.
    pub fn apply_ack_with_evidence(
        &mut self,
        ranges: impl Iterator<Item = AckRange> + Clone,
        mut on_acked: impl FnMut(SentPacket),
    ) -> Result<AckEvidence, ApplyAckError> {
        let mut validation = ranges.clone();
        let first = validation.next().ok_or(ApplyAckError::InvalidRanges)?;
        if first.smallest > first.largest {
            return Err(ApplyAckError::InvalidRanges);
        }
        let mut previous_smallest = first.smallest;
        for range in validation {
            if range.smallest > range.largest || previous_smallest <= range.largest {
                return Err(ApplyAckError::InvalidRanges);
            }
            previous_smallest = range.smallest;
        }
        let highest = PacketNumber::new(first.largest)
            .filter(|number| self.last_sent.is_some_and(|sent| *number <= sent.number))
            .ok_or(ApplyAckError::BeyondLastSend)?;
        self.largest_acked = self.largest_acked.max(Some(highest));

        let mut ranges = ranges.peekable();
        for entry in self.outstanding.iter_mut().rev() {
            let number = entry.packet.number.get();
            while ranges.peek().is_some_and(|range| range.smallest > number) {
                ranges.next();
            }
            entry.acked = ranges.peek().is_some_and(|range| number <= range.largest);
        }
        let mut evidence = AckEvidence::default();
        let flight = &mut self.probe_flight;
        self.outstanding.retain(|entry| {
            if entry.acked {
                if entry.packet.number == highest {
                    evidence.largest_newly_acked = Some(entry.packet);
                }
                evidence.newly_acked_ack_eliciting |= entry.ack_eliciting;
                on_acked(entry.packet);
                flight.remove(entry);
            }
            !entry.acked
        });
        Ok(evidence)
    }

    /// Removes packets newly classified as lost and reports them in send
    /// order. Returns the earliest representable future loss deadline,
    /// relative to the same monotonic epoch as the send timestamps.
    /// `now` must not precede the most recent send and must not go backward
    /// between calls. This does not arm a runtime timer or schedule a retry.
    pub fn detect_losses(
        &mut self,
        now: Duration,
        thresholds: LossThresholds,
        mut on_lost: impl FnMut(SentPacket, LossAssessment),
    ) -> Option<Duration> {
        let mut next_deadline: Option<Duration> = None;
        let flight = &mut self.probe_flight;
        self.outstanding.retain(|entry| {
            let packet = entry.packet;
            match thresholds.assess(
                packet.number,
                self.largest_acked,
                now.saturating_sub(packet.sent_at),
            ) {
                cause @ (LossAssessment::PacketThreshold | LossAssessment::TimeThreshold) => {
                    on_lost(packet, cause);
                    flight.remove(entry);
                    false
                }
                LossAssessment::Awaiting { retry_in } => {
                    if let Some(deadline) = retry_in.and_then(|retry| now.checked_add(retry)) {
                        next_deadline =
                            Some(next_deadline.map_or(deadline, |next| next.min(deadline)));
                    }
                    true
                }
                LossAssessment::NoLaterAcknowledgment => true,
            }
        });
        next_deadline
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LossAssessment::{PacketThreshold, TimeThreshold};

    fn n(value: u64) -> PacketNumber {
        PacketNumber::new(value).unwrap()
    }

    fn send(number: u64, sent_ms: u64) -> SentPacket {
        SentPacket {
            number: n(number),
            sent_at: Duration::from_millis(sent_ms),
        }
    }

    fn ack(smallest: u64, largest: u64) -> AckRange {
        AckRange { smallest, largest }
    }

    fn thresholds() -> LossThresholds {
        LossThresholds::from_rtt(
            Duration::from_millis(8),
            Duration::ZERO,
            Duration::from_millis(1),
        )
    }

    #[test]
    fn applies_two_ranges_before_loss_and_never_reports_again() {
        let mut sent = SentPackets::new(8);
        for number in 0..=6 {
            sent.record_send(send(number, number), true).unwrap();
        }
        let mut acked = Vec::new();
        let mut lost = Vec::new();
        sent.apply_validated_ack(&[ack(5, 6), ack(0, 1)], |p| acked.push(p.number))
            .unwrap();
        assert_eq!(acked, [n(0), n(1), n(5), n(6)]);
        assert_eq!(
            sent.detect_losses(Duration::from_millis(7), thresholds(), |p, why| lost
                .push((p.number, why))),
            Some(Duration::from_millis(13))
        );
        assert_eq!(lost, [(n(2), PacketThreshold), (n(3), PacketThreshold)]);
        // Old/duplicate ACKs cannot lower the watermark or release records again.
        sent.apply_validated_ack(&[ack(0, 1)], |_| panic!("duplicate ACK"))
            .unwrap();
        assert_eq!(sent.largest_acked(), Some(n(6)));
        assert_eq!(
            sent.detect_losses(Duration::from_millis(13), thresholds(), |p, why| lost
                .push((p.number, why))),
            None
        );
        assert_eq!(lost.last(), Some(&(n(4), TimeThreshold)));
        assert_eq!(sent.outstanding().len(), 0);
        sent.apply_validated_ack(&[ack(4, 4)], |_| panic!("already removed"))
            .unwrap();
    }

    #[test]
    fn rejection_is_atomic_and_does_not_make_another_space_lose_packets() {
        let mut other = SentPackets::new(2);
        let mut sent = SentPackets::new(2);
        other.record_send(send(0, 0), true).unwrap();
        sent.record_send(send(0, 0), true).unwrap();
        sent.record_send(send(5, 5), true).unwrap();
        for ranges in [
            &[][..],
            &[ack(5, 5), ack(0, 5)],
            &[ack(5, 4)],
            &[ack(0, 0), ack(5, 5)],
        ] {
            assert_eq!(
                sent.apply_validated_ack(ranges, |_| panic!()),
                Err(ApplyAckError::InvalidRanges)
            );
        }
        assert_eq!(
            sent.apply_validated_ack(&[ack(6, 6), ack(0, 0)], |_| panic!()),
            Err(ApplyAckError::BeyondLastSend)
        );
        assert_eq!(sent.largest_acked(), None);
        assert_eq!(sent.outstanding().len(), 2);
        sent.apply_validated_ack(&[ack(5, 5)], |_| {}).unwrap();
        assert_eq!(
            other.detect_losses(Duration::MAX, thresholds(), |_, _| panic!()),
            None
        );
        assert_eq!(other.outstanding().len(), 1);
    }

    #[test]
    fn capacity_does_not_advance_the_sent_watermark_or_block_ack_only_sends() {
        let mut sent = SentPackets::new(1);
        sent.record_send(send(2, 1), true).unwrap();
        assert!(!sent.can_record_in_flight());
        assert_eq!(
            sent.record_send(send(4, 2), true),
            Err(RecordSendError::Full)
        );
        assert_eq!(
            sent.apply_validated_ack(&[ack(4, 4)], |_| panic!()),
            Err(ApplyAckError::BeyondLastSend)
        );
        sent.record_send(send(3, 2), false).unwrap();
        sent.apply_validated_ack(&[ack(2, 3)], |p| assert_eq!(p.number, n(2)))
            .unwrap();
        assert!(sent.can_record_in_flight());
        assert_eq!(
            sent.record_send(send(3, 3), true),
            Err(RecordSendError::OutOfOrder)
        );
        assert_eq!(
            sent.record_send(send(4, 1), true),
            Err(RecordSendError::OutOfOrder)
        );
        sent.record_send(send(4, 2), true).unwrap();
    }

    #[test]
    fn ignored_or_unretained_largest_does_not_reuse_a_smaller_timestamp() {
        let mut sent = SentPackets::new(3);
        sent.record_ack_eliciting_send(send(1, 2)).unwrap();
        sent.record_send(send(2, 3), false).unwrap();
        let acked = sent
            .apply_ack_with_evidence([ack(1, 2)].into_iter(), |_| {})
            .unwrap();
        assert!(acked.newly_acked_ack_eliciting);
        assert_eq!(acked.largest_newly_acked, None);
        sent.record_send(send(3, 4), true).unwrap();
        let acked = sent
            .apply_ack_with_evidence([ack(3, 3)].into_iter(), |_| {})
            .unwrap();
        assert!(!acked.newly_acked_ack_eliciting);
        assert_eq!(acked.largest_newly_acked, Some(send(3, 4)));
    }

    #[test]
    fn an_unrepresentable_deadline_does_not_wrap_or_mark_loss() {
        let mut sent = SentPackets::new(1);
        let now = Duration::MAX - Duration::from_millis(1);
        for (number, in_flight) in [(0, true), (1, false)] {
            sent.record_send(
                SentPacket {
                    number: n(number),
                    sent_at: now,
                },
                in_flight,
            )
            .unwrap();
        }
        sent.apply_validated_ack(&[ack(1, 1)], |_| panic!())
            .unwrap();
        assert_eq!(sent.detect_losses(now, thresholds(), |_, _| panic!()), None);
        assert_eq!(sent.outstanding().len(), 1);
    }
}

//! Runtime-independent, per-path round-trip time estimation for QUIC.

use core::time::Duration;

use crate::LossThresholds;

/// A locally timed acknowledgment before adjusting for the peer's ACK delay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RttSample(Duration);

impl RttSample {
    /// Forms a sample only if the ACK frame's largest number was newly
    /// acknowledged and the ACK newly acknowledged an ack-eliciting packet.
    /// The latter need not be the packet with the largest number.
    ///
    /// The driver authenticates and validates the ACK in its packet number
    /// space, tracks send times, and excludes packets sent on other paths.
    /// Supply timestamps from the same monotonic epoch; the ACK timestamp
    /// should exclude any known local deferral before handshake confirmation.
    pub fn from_ack(
        ack_at: Duration,
        largest_newly_acked_sent_at: Option<Duration>,
        newly_acked_ack_eliciting: bool,
    ) -> Option<Self> {
        if !newly_acked_ack_eliciting {
            return None;
        }
        ack_at.checked_sub(largest_newly_acked_sent_at?).map(Self)
    }

    /// The raw local measurement.
    pub const fn elapsed(self) -> Duration {
        self.0
    }
}

/// How to account for the decoded peer-reported delay on this ACK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckDelayPolicy {
    /// Ignore the peer's delay, e.g. for an Initial packet.
    Ignore,
    /// Use a plausible delay without applying the negotiated cap.
    BeforeHandshakeConfirmation,
    /// Cap a plausible delay after the handshake has been confirmed.
    HandshakeConfirmed {
        /// The peer's negotiated maximum acknowledgment delay.
        max_ack_delay: Duration,
    },
}

/// Per-path RTT estimates (RFC 9002 §5 and verified erratum 7539).
/// This does not read a clock, track packets or arm a runtime timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RttEstimator {
    latest: Option<Duration>,
    minimum: Option<Duration>,
    smoothed: Duration,
    variation: Duration,
}

impl RttEstimator {
    /// Starts a fresh path with a caller-provided initial RTT. Until the
    /// first accepted sample, smoothed RTT is this value and variation half.
    pub fn new(initial_rtt: Duration) -> Self {
        Self {
            latest: None,
            minimum: None,
            smoothed: initial_rtt,
            variation: initial_rtt / 2,
        }
    }

    /// The most recent raw RTT, or none before a sample.
    pub const fn latest(&self) -> Option<Duration> {
        self.latest
    }

    /// The minimum raw RTT, unaffected by peer-reported delay.
    pub const fn minimum(&self) -> Option<Duration> {
        self.minimum
    }

    /// The weighted RTT estimate, initialized even before the first sample.
    pub const fn smoothed(&self) -> Duration {
        self.smoothed
    }

    /// Smoothed absolute deviation from the prior RTT estimate.
    pub const fn variation(&self) -> Duration {
        self.variation
    }

    /// Updates the estimates using the validated local sample. `ack_delay`
    /// is the decoded duration (not the encoded QUIC varint). The first
    /// sample always replaces the initial estimates without subtracting it.
    pub fn observe(&mut self, sample: RttSample, ack_delay: Duration, policy: AckDelayPolicy) {
        let raw = sample.elapsed();
        self.latest = Some(raw);
        let Some(previous_minimum) = self.minimum else {
            self.minimum = Some(raw);
            self.smoothed = raw;
            self.variation = raw / 2;
            return;
        };

        let minimum = previous_minimum.min(raw);
        self.minimum = Some(minimum);
        let delay = match policy {
            AckDelayPolicy::Ignore => Duration::ZERO,
            AckDelayPolicy::BeforeHandshakeConfirmation => ack_delay,
            AckDelayPolicy::HandshakeConfirmed { max_ack_delay } => ack_delay.min(max_ack_delay),
        };
        // Rearranged to avoid overflowing minimum + delay.
        let adjusted = if raw - minimum >= delay {
            raw - delay
        } else {
            raw
        };
        let deviation = self.smoothed.abs_diff(adjusted);
        self.variation = weighted(self.variation, deviation, 4);
        self.smoothed = weighted(self.smoothed, adjusted, 8);
    }

    /// Derives the loss thresholds without requiring a second RTT estimate
    /// from the caller. Before the first sample use the initial RTT.
    pub fn loss_thresholds(&self, granularity: Duration) -> LossThresholds {
        LossThresholds::from_rtt(
            self.latest.unwrap_or(self.smoothed),
            self.smoothed,
            granularity,
        )
    }
}

impl Default for RttEstimator {
    /// RFC 9002's recommended initial RTT when no prior estimate is available.
    fn default() -> Self {
        Self::new(Duration::from_millis(333))
    }
}

fn weighted(previous: Duration, sample: Duration, denominator: u128) -> Duration {
    // At most eight Duration::MAX values above the divider; they fit in
    // u128 and the weighted result never exceeds Duration::MAX.
    let nanos = (previous.as_nanos() * (denominator - 1) + sample.as_nanos()) / denominator;
    Duration::new(
        (nanos / 1_000_000_000) as u64,
        (nanos % 1_000_000_000) as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AckRange, LossAssessment, PacketNumber, SentPacket, SentPackets};

    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    fn from_raw(ms_: u64) -> RttSample {
        RttSample::from_ack(ms(ms_), Some(Duration::ZERO), true).unwrap()
    }

    #[test]
    fn only_a_new_largest_with_an_eliciting_ack_gives_a_sample() {
        assert_eq!(RttSample::from_ack(ms(20), None, true), None);
        assert_eq!(RttSample::from_ack(ms(20), Some(ms(10)), false), None);
        assert_eq!(RttSample::from_ack(ms(20), Some(ms(30)), true), None);
        assert_eq!(
            RttSample::from_ack(ms(20), Some(ms(15)), true)
                .unwrap()
                .elapsed(),
            ms(5)
        );
    }

    #[test]
    fn first_sample_replaces_initial_and_variation_uses_old_average() {
        let mut rtt = RttEstimator::default();
        assert_eq!(rtt.smoothed(), ms(333));
        assert_eq!(rtt.variation(), Duration::from_micros(166_500));
        assert_eq!(rtt.minimum(), None);
        assert_eq!(rtt.latest(), None);
        rtt.observe(
            from_raw(80),
            ms(60),
            AckDelayPolicy::BeforeHandshakeConfirmation,
        );
        assert_eq!(
            (rtt.smoothed(), rtt.variation(), rtt.minimum()),
            (ms(80), ms(40), Some(ms(80)))
        );
        rtt.observe(from_raw(160), Duration::ZERO, AckDelayPolicy::Ignore);
        assert_eq!(
            (rtt.smoothed(), rtt.variation(), rtt.latest()),
            (ms(90), ms(50), Some(ms(160)))
        );
    }

    #[test]
    fn checks_delay_against_minimum_and_caps_only_after_confirmation() {
        let mut base = RttEstimator::default();
        base.observe(from_raw(80), Duration::ZERO, AckDelayPolicy::Ignore);
        let mut confirmed = base;
        confirmed.observe(
            from_raw(160),
            ms(50),
            AckDelayPolicy::HandshakeConfirmed {
                max_ack_delay: ms(16),
            },
        );
        assert_eq!(
            (confirmed.smoothed(), confirmed.minimum()),
            (ms(88), Some(ms(80)))
        );
        let mut handshake = base;
        handshake.observe(
            from_raw(160),
            ms(48),
            AckDelayPolicy::BeforeHandshakeConfirmation,
        );
        assert_eq!(handshake.smoothed(), ms(84));
        base.observe(
            from_raw(160),
            Duration::MAX,
            AckDelayPolicy::BeforeHandshakeConfirmation,
        );
        assert_eq!(base.smoothed(), ms(90));
        base.observe(
            from_raw(50),
            ms(2),
            AckDelayPolicy::BeforeHandshakeConfirmation,
        );
        assert_eq!(
            (base.minimum(), base.latest(), base.smoothed()),
            (Some(ms(50)), Some(ms(50)), ms(85))
        );
    }

    #[test]
    fn extreme_values_are_bounded_and_round_once() {
        let mut rtt = RttEstimator::new(Duration::MAX);
        rtt.observe(
            RttSample(Duration::MAX),
            Duration::ZERO,
            AckDelayPolicy::Ignore,
        );
        rtt.observe(
            RttSample(Duration::MAX),
            Duration::ZERO,
            AckDelayPolicy::Ignore,
        );
        assert_eq!(rtt.smoothed(), Duration::MAX);
        assert_eq!(
            weighted(Duration::from_nanos(1), Duration::from_nanos(1), 8),
            Duration::from_nanos(1)
        );
    }

    #[test]
    fn measured_rtt_drives_the_journals_next_loss_deadline() {
        let mut sent = SentPackets::new(4);
        let mut rtt = RttEstimator::default();
        for (number, timestamp) in [(0, ms(9)), (1, ms(10))] {
            sent.record_send(
                SentPacket {
                    number: PacketNumber::new(number).unwrap(),
                    sent_at: timestamp,
                },
                true,
            )
            .unwrap();
        }
        let now = ms(26);
        let mut newest = None;
        sent.apply_validated_ack(
            &[AckRange {
                smallest: 1,
                largest: 1,
            }],
            |p| newest = Some(p.sent_at),
        )
        .unwrap();
        rtt.observe(
            RttSample::from_ack(now, newest, true).unwrap(),
            Duration::ZERO,
            AckDelayPolicy::Ignore,
        );
        let thresholds = rtt.loss_thresholds(ms(1));
        assert_eq!(
            sent.detect_losses(now, thresholds, |_, _| panic!()),
            Some(ms(27))
        );
        let mut lost = None;
        assert_eq!(
            sent.detect_losses(ms(27), thresholds, |p, why| lost =
                Some((p.number.get(), why))),
            None
        );
        assert_eq!(lost, Some((0, LossAssessment::TimeThreshold)));
        assert_eq!(sent.outstanding().len(), 0);
    }
}

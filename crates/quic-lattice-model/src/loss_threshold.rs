//! Runtime-independent QUIC loss thresholds (RFC 9002 §6.1).

use core::time::Duration;

use crate::PacketNumber;

/// Recommended packet-number gap for declaring loss (RFC 9002 §6.1.1).
const PACKET_THRESHOLD: u64 = 3;

/// Outcome for one outstanding, in-flight packet in a single number space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LossAssessment {
    /// There is no later acknowledged packet to support a loss decision.
    NoLaterAcknowledgment,
    /// Reordering is still plausible; optionally wake after this duration.
    /// No delay is supplied when the mathematical time threshold cannot be
    /// represented as a `Duration`. The packet threshold still applies.
    Awaiting {
        /// Delay from the supplied packet age, not an absolute clock reading.
        retry_in: Option<Duration>,
    },
    /// A later acknowledged packet crossed the packet-number threshold.
    PacketThreshold,
    /// A later acknowledgment exists and the reordering time elapsed.
    TimeThreshold,
}

/// RFC 9002 default packet threshold and a reordering delay computed from
/// the latest and smoothed RTT for the path. This value has no clock,
/// does not store sent packets and never schedules a retransmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LossThresholds {
    reordering_delay: Option<Duration>,
}

impl LossThresholds {
    /// Uses the greater RTT estimate, multiplied by 9/8 and rounded up
    /// to a nanosecond, with at least the supplied clock granularity.
    /// When no sample exists, the driver supplies its initial RTT estimate.
    /// `granularity` should describe the actual timeout clock.
    #[must_use]
    pub fn from_rtt(latest: Duration, smoothed: Duration, granularity: Duration) -> Self {
        let rtt = latest.max(smoothed);
        let fraction = rtt / 8;
        // A whole second is divisible by eight in nanoseconds.
        let round_up = Duration::from_nanos(u64::from(!rtt.subsec_nanos().is_multiple_of(8)));
        let reordering_delay = rtt
            .checked_add(fraction)
            .and_then(|delay| delay.checked_add(round_up))
            .map(|delay| delay.max(granularity).max(Duration::from_nanos(1)));
        Self { reordering_delay }
    }

    /// Classifies an unacknowledged, in-flight packet. The caller must pass
    /// only validated ACKs for sent packets in the **same packet number space**.
    /// `age` is measured on the caller's monotonic clock. A packet at or beyond
    /// the largest acknowledged number is never considered lost here.
    #[must_use]
    pub fn assess(
        self,
        packet: PacketNumber,
        largest_acked: Option<PacketNumber>,
        age: Duration,
    ) -> LossAssessment {
        let Some(later) = largest_acked.filter(|later| *later > packet) else {
            return LossAssessment::NoLaterAcknowledgment;
        };
        if later.get() - packet.get() >= PACKET_THRESHOLD {
            return LossAssessment::PacketThreshold;
        }
        match self.reordering_delay {
            Some(delay) if age >= delay => LossAssessment::TimeThreshold,
            delay => LossAssessment::Awaiting {
                retry_in: delay.map(|value| value - age),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use LossAssessment::{Awaiting, NoLaterAcknowledgment, PacketThreshold, TimeThreshold};

    fn n(value: u64) -> PacketNumber {
        PacketNumber::new(value).unwrap()
    }

    #[test]
    fn only_a_later_ack_in_this_space_enables_a_loss_decision() {
        let time = Duration::from_millis(10);
        let thresholds = LossThresholds::from_rtt(time, time, Duration::from_millis(1));
        for highest in [None, Some(n(8)), Some(n(9))] {
            assert_eq!(
                thresholds.assess(n(9), highest, Duration::MAX),
                NoLaterAcknowledgment
            );
        }
        assert_eq!(
            thresholds.assess(
                n(PacketNumber::MAX - 3),
                Some(n(PacketNumber::MAX)),
                Duration::ZERO
            ),
            PacketThreshold
        );
        assert_eq!(
            thresholds.assess(n(9), Some(n(11)), Duration::ZERO),
            Awaiting {
                retry_in: Some(Duration::from_micros(11_250))
            }
        );
    }

    #[test]
    fn delay_uses_the_larger_rtt_and_preserves_a_reordering_window() {
        let ms = Duration::from_millis;
        for (latest, smoothed) in [(ms(80), ms(100)), (ms(100), ms(80))] {
            let thresholds = LossThresholds::from_rtt(latest, smoothed, ms(1));
            assert_eq!(
                thresholds.assess(n(1), Some(n(2)), ms(112)),
                Awaiting {
                    retry_in: Some(Duration::from_micros(500))
                }
            );
            assert_eq!(
                thresholds.assess(n(1), Some(n(2)), Duration::from_micros(112_500)),
                TimeThreshold
            );
        }
    }

    #[test]
    fn granularity_and_fractional_rounding_never_make_loss_early() {
        let ns = Duration::from_nanos;
        assert_eq!(
            LossThresholds::from_rtt(ns(9), ns(0), ns(0)).assess(n(4), Some(n(5)), ns(10)),
            Awaiting {
                retry_in: Some(ns(1))
            }
        );
        assert_eq!(
            LossThresholds::from_rtt(ns(9), ns(0), ns(20)).assess(n(4), Some(n(5)), ns(19)),
            Awaiting {
                retry_in: Some(ns(1))
            }
        );
    }

    #[test]
    fn overflow_cannot_arm_a_premature_timer_or_hide_packet_threshold_loss() {
        let thresholds = LossThresholds::from_rtt(Duration::MAX, Duration::ZERO, Duration::ZERO);
        assert_eq!(
            thresholds.assess(n(10), Some(n(12)), Duration::MAX),
            Awaiting { retry_in: None }
        );
        assert_eq!(
            thresholds.assess(n(10), Some(n(13)), Duration::MAX),
            PacketThreshold
        );
    }
}

//! Peer acknowledgment-delay settings and their recovery policy.

use core::time::Duration;

use crate::{AckDelayPolicy, PacketNumberSpace, ProbePhase, VarInt};

/// QUIC v1 acknowledgment timing from the authenticated peer (RFC 9000 §18.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckTiming {
    exponent: u8,
    max_delay_ms: u16,
}

impl AckTiming {
    /// Largest legal ACK Delay exponent.
    pub const MAX_EXPONENT: u64 = 20;
    /// Largest legal maximum ACK delay, in milliseconds.
    pub const MAX_DELAY_MS: u64 = (1 << 14) - 1;

    /// Standard timing when both transport parameters are absent.
    pub const DEFAULT: Self = Self {
        exponent: 3,
        max_delay_ms: 25,
    };

    /// Rejects exponents above 20 and maximum delays of 2^14 ms or more.
    pub const fn new(exponent: u64, max_delay_ms: u64) -> Option<Self> {
        if exponent <= Self::MAX_EXPONENT && max_delay_ms <= Self::MAX_DELAY_MS {
            Some(Self {
                exponent: exponent as u8,
                max_delay_ms: max_delay_ms as u16,
            })
        } else {
            None
        }
    }

    /// The peer's ACK Delay exponent.
    pub const fn exponent(self) -> u8 {
        self.exponent
    }

    /// The peer's maximum ACK delay.
    pub const fn max_delay(self) -> Duration {
        Duration::from_millis(self.max_delay_ms as u64)
    }

    /// Scales the raw ACK Delay by the peer's exponent without truncating
    /// the intermediate microsecond count. This is not the RTT correction:
    /// recovery applies the space- and handshake-specific policy separately.
    pub const fn decode_delay(self, raw: VarInt) -> Duration {
        let micros = (raw.get() as u128) << self.exponent;
        // Even (2^62 - 1) << 20 fits in u64 *seconds*, but not microseconds.
        Duration::new(
            (micros / 1_000_000) as u64,
            ((micros % 1_000_000) * 1_000) as u32,
        )
    }

    /// Selects the RTT correction for this ACK's packet number space.
    /// Always ignores Initial and Handshake delays; after confirmation,
    /// application data uses the negotiated cap (RFC 9002 §5.3).
    pub const fn recovery_policy(
        self,
        space: PacketNumberSpace,
        confirmed: bool,
    ) -> AckDelayPolicy {
        match (space, confirmed) {
            (PacketNumberSpace::Initial | PacketNumberSpace::Handshake, _) => {
                AckDelayPolicy::Ignore
            }
            (PacketNumberSpace::ApplicationData, false) => {
                AckDelayPolicy::BeforeHandshakeConfirmation
            }
            (PacketNumberSpace::ApplicationData, true) => AckDelayPolicy::HandshakeConfirmed {
                max_ack_delay: self.max_delay(),
            },
        }
    }

    /// Timer policy for a confirmed connection having amplification credit.
    pub const fn confirmed_probe_phase(self) -> ProbePhase {
        ProbePhase::Confirmed {
            max_ack_delay: self.max_delay(),
        }
    }
}

impl Default for AckTiming {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_wire_delays_are_exact_and_do_not_overflow() {
        let timing = AckTiming::new(20, 16383).unwrap();
        let raw = VarInt::new(VarInt::MAX).unwrap();
        let micros = u128::from(raw.get()) * 1_048_576;
        assert_eq!(timing.decode_delay(raw).as_micros(), micros);
        assert!(AckTiming::new(21, 0).is_none());
        assert!(AckTiming::new(0, 16384).is_none());
    }

    #[test]
    fn only_confirmed_application_data_uses_the_peer_cap() {
        let timing = AckTiming::new(0, 18).unwrap();
        for space in [PacketNumberSpace::Initial, PacketNumberSpace::Handshake] {
            for confirmed in [false, true] {
                assert_eq!(
                    timing.recovery_policy(space, confirmed),
                    AckDelayPolicy::Ignore
                );
            }
        }
        let max_ack_delay = Duration::from_millis(18);
        assert_eq!(
            timing.recovery_policy(PacketNumberSpace::ApplicationData, false),
            AckDelayPolicy::BeforeHandshakeConfirmation
        );
        assert_eq!(
            timing.recovery_policy(PacketNumberSpace::ApplicationData, true),
            AckDelayPolicy::HandshakeConfirmed { max_ack_delay }
        );
        assert_eq!(
            timing.confirmed_probe_phase(),
            ProbePhase::Confirmed { max_ack_delay }
        );
    }
}

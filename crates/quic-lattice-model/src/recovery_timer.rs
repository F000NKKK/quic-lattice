//! Select the next QUIC loss detection or probe deadline, without a clock.

use core::time::Duration;

use crate::{RttEstimator, SentPackets};

/// Packet number spaces have independent loss deadlines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketNumberSpace {
    /// Initial packets.
    Initial,
    /// Handshake packets.
    Handshake,
    /// 0-RTT and 1-RTT packets.
    ApplicationData,
}

/// Recovery timer input for a single packet number space.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpaceTimers {
    /// Loss deadline from the outstanding journal, if any.
    pub loss_at: Option<Duration>,
    /// Last ack-eliciting send time, supplied only while at least one such
    /// packet is still in flight in this space.
    pub last_ack_eliciting_send: Option<Duration>,
}

impl SpaceTimers {
    /// Reads the PTO anchor for this space without walking the send records.
    /// Pass the loss deadline from the same journal's latest loss assessment.
    pub const fn from_journal(journal: &SentPackets, loss_at: Option<Duration>) -> Self {
        Self {
            loss_at,
            last_ack_eliciting_send: journal.last_ack_eliciting_send(),
        }
    }
}

/// The endpoint state affecting whether a probe can be sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbePhase {
    /// The server cannot send more bytes under its anti-amplification limit.
    AmplificationBlocked,
    /// The handshake is not confirmed, and only in-flight work needs probes.
    Handshake,
    /// The client must also solicit address validation when nothing is in
    /// flight. The driver supplies whether Handshake keys are ready.
    ClientAwaitingAddressValidation {
        /// Use a Handshake packet, otherwise use an Initial packet.
        handshake_keys: bool,
    },
    /// Handshake confirmed; Application Data probes may use peer ACK delay.
    Confirmed {
        /// Peer maximum acknowledgment delay.
        max_ack_delay: Duration,
    },
}

/// The action a driver should consider when its timer expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    /// Run time-threshold loss detection in this space.
    DetectLoss,
    /// Send an ack-eliciting probe; this does not declare any packet lost.
    Probe,
}

/// One selected deadline from a monotonic epoch supplied by the driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryDeadline {
    /// Packet number space associated with the deadline.
    pub space: PacketNumberSpace,
    /// Clock reading at expiry. May be in the past.
    pub at: Duration,
    /// Action upon expiry.
    pub action: RecoveryAction,
}

/// The connection-wide probe backoff exponent (RFC 9002 §6.2).
/// Choosing or inspecting a deadline never changes this value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeBackoff {
    consecutive: u32,
}

impl ProbeBackoff {
    /// Pass this value to [RecoveryTimers::next_deadline] for every space.
    pub const fn exponent(&self) -> u32 {
        self.consecutive
    }

    /// Records that a probe round was sent due to PTO. Call once even if two
    /// datagrams were sent. Blocked writes and loss-only timer events do not
    /// count as a probe round.
    pub fn probe_sent(&mut self) {
        self.consecutive = self.consecutive.saturating_add(1);
    }

    /// Processes an authenticated ACK after applying its verified ranges.
    /// The caller reports whether it newly acknowledged a sent packet and
    /// whether peer validation of the local address is known complete.
    /// Servers can supply true for the latter under RFC 9002 Appendix A.8.
    pub fn acknowledged(&mut self, newly_acked: bool, peer_validated_local_address: bool) {
        if newly_acked && peer_validated_local_address {
            self.consecutive = 0;
        }
    }

    /// Discarding Initial or Handshake keys resets the backoff. A key
    /// update within Application Data does not discard its number space.
    /// Remove discarded-space timer inputs before selecting the next timer.
    pub fn keys_discarded(&mut self, space: PacketNumberSpace) {
        if matches!(
            space,
            PacketNumberSpace::Initial | PacketNumberSpace::Handshake
        ) {
            self.consecutive = 0;
        }
    }
}

/// Per-space deadline inputs, excluding spaces whose keys are discarded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecoveryTimers {
    /// Initial packet deadlines.
    pub initial: SpaceTimers,
    /// Handshake packet deadlines.
    pub handshake: SpaceTimers,
    /// Application Data packet deadlines.
    pub application_data: SpaceTimers,
}

impl RecoveryTimers {
    /// Selects the next timer action (RFC 9002 §6.2 and Appendix A.8).
    /// Pending time-threshold loss detection wins over a probe.
    /// `consecutive_ptos` is the connection-wide backoff exponent.
    ///
    /// The inputs must use a common monotonic epoch. `now` anchors only
    /// the pre-validation client probe with no ack-eliciting sends outstanding.
    /// Unrepresentable probe deadlines are not armed; the driver owns the
    /// idle deadline, backoff resets, and the actual scheduling and sends.
    pub fn next_deadline(
        self,
        now: Duration,
        rtt: &RttEstimator,
        granularity: Duration,
        phase: ProbePhase,
        consecutive_ptos: u32,
    ) -> Option<RecoveryDeadline> {
        use PacketNumberSpace::{ApplicationData, Handshake, Initial};
        let spaces = [
            (Initial, self.initial),
            (Handshake, self.handshake),
            (ApplicationData, self.application_data),
        ];
        if let Some((space, at)) = spaces
            .iter()
            .filter_map(|(space, timers)| Some((*space, timers.loss_at?)))
            .min_by_key(|(_, at)| *at)
        {
            return Some(RecoveryDeadline {
                space,
                at,
                action: RecoveryAction::DetectLoss,
            });
        }
        if phase == ProbePhase::AmplificationBlocked {
            return None;
        }
        let application_delay = match phase {
            ProbePhase::Confirmed { max_ack_delay } => Some(max_ack_delay),
            _ => None,
        };
        let base_nanos = rtt.smoothed().as_nanos()
            + (4 * rtt.variation().as_nanos())
                .max(granularity.as_nanos())
                .max(1);
        let backoff = 1u128.checked_shl(consecutive_ptos)?;
        let probe = |space, sent_at: Duration, added: Duration| {
            let duration = (base_nanos + added.as_nanos()).checked_mul(backoff)?;
            let expiry = sent_at.as_nanos().checked_add(duration)?;
            let seconds = (expiry / 1_000_000_000).try_into().ok()?;
            Some(RecoveryDeadline {
                space,
                at: Duration::new(seconds, (expiry % 1_000_000_000) as u32),
                action: RecoveryAction::Probe,
            })
        };
        if let ProbePhase::ClientAwaitingAddressValidation { handshake_keys } = phase
            && spaces
                .iter()
                .all(|(_, timers)| timers.last_ack_eliciting_send.is_none())
        {
            return probe(
                if handshake_keys { Handshake } else { Initial },
                now,
                Duration::ZERO,
            );
        }
        spaces
            .iter()
            .filter_map(|(space, timers)| {
                let sent_at = timers.last_ack_eliciting_send?;
                let added = if *space == ApplicationData {
                    application_delay?
                } else {
                    Duration::ZERO
                };
                probe(*space, sent_at, added)
            })
            .min_by_key(|deadline| deadline.at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PacketNumberSpace::{ApplicationData, Handshake, Initial};
    use RecoveryAction::{DetectLoss, Probe};

    fn ms(v: u64) -> Duration {
        Duration::from_millis(v)
    }

    fn send(v: u64) -> SpaceTimers {
        SpaceTimers {
            last_ack_eliciting_send: Some(ms(v)),
            ..SpaceTimers::default()
        }
    }

    fn expected(
        space: PacketNumberSpace,
        at: u64,
        action: RecoveryAction,
    ) -> Option<RecoveryDeadline> {
        Some(RecoveryDeadline {
            space,
            at: ms(at),
            action,
        })
    }

    fn next(t: RecoveryTimers, phase: ProbePhase, count: u32) -> Option<RecoveryDeadline> {
        t.next_deadline(ms(500), &RttEstimator::new(ms(20)), ms(1), phase, count)
    }

    #[test]
    fn loss_has_priority_even_if_a_probe_would_fire_earlier() {
        let t = RecoveryTimers {
            initial: send(0),
            handshake: SpaceTimers {
                loss_at: Some(ms(81)),
                ..send(20)
            },
            application_data: SpaceTimers {
                loss_at: Some(ms(80)),
                ..send(30)
            },
        };
        assert_eq!(
            next(t, ProbePhase::Handshake, 0),
            expected(ApplicationData, 80, DetectLoss)
        );
        assert_eq!(
            next(t, ProbePhase::AmplificationBlocked, 0),
            expected(ApplicationData, 80, DetectLoss)
        );
    }

    #[test]
    fn app_data_waits_for_confirmation_and_only_it_adds_peer_ack_delay() {
        let t = RecoveryTimers {
            initial: send(25),
            handshake: send(24),
            application_data: send(1),
        };
        let confirmed = ProbePhase::Confirmed {
            max_ack_delay: ms(10),
        };
        assert_eq!(
            next(t, ProbePhase::Handshake, 0),
            expected(Handshake, 84, Probe)
        );
        assert_eq!(next(t, confirmed, 0), expected(ApplicationData, 71, Probe));
        assert_eq!(next(t, confirmed, 2), expected(Handshake, 264, Probe));
        assert_eq!(next(t, ProbePhase::AmplificationBlocked, 0), None);
    }

    #[test]
    fn handshake_client_can_probe_when_no_packets_are_flying() {
        let t = RecoveryTimers::default();
        for (handshake_keys, space) in [(false, Initial), (true, Handshake)] {
            let phase = ProbePhase::ClientAwaitingAddressValidation { handshake_keys };
            assert_eq!(next(t, phase, 0), expected(space, 560, Probe));
            assert_eq!(next(t, phase, 1), expected(space, 620, Probe));
        }
        assert_eq!(next(t, ProbePhase::Handshake, 0), None);
    }

    #[test]
    fn journal_keeps_latest_eliciting_send_until_the_last_eliciting_packet_leaves() {
        use crate::{AckRange, PacketNumber, RecordSendError, SentPacket, SentPackets};

        let packet = |number, time| SentPacket {
            number: PacketNumber::new(number).unwrap(),
            sent_at: ms(time),
        };
        let mut sent = SentPackets::new(3);
        sent.record_ack_eliciting_send(packet(0, 10)).unwrap();
        sent.record_ack_eliciting_send(packet(1, 20)).unwrap();
        sent.record_send(packet(2, 25), true).unwrap(); // PADDING only.
        assert_eq!(
            sent.record_ack_eliciting_send(packet(3, 50)),
            Err(RecordSendError::Full)
        );
        let timers = |journal: &SentPackets, loss_at| RecoveryTimers {
            handshake: SpaceTimers::from_journal(journal, loss_at),
            ..RecoveryTimers::default()
        };
        let ack = |value| {
            [AckRange {
                smallest: value,
                largest: value,
            }]
        };
        assert_eq!(
            next(timers(&sent, None), ProbePhase::Handshake, 0),
            expected(Handshake, 80, Probe)
        );
        sent.apply_validated_ack(&ack(1), |_| {}).unwrap();
        sent.apply_validated_ack(&ack(1), |_| panic!("duplicate ACK"))
            .unwrap();
        assert_eq!(
            next(timers(&sent, None), ProbePhase::Handshake, 0),
            expected(Handshake, 80, Probe)
        );

        let rtt = RttEstimator::new(ms(20));
        let loss_at = sent.detect_losses(ms(25), rtt.loss_thresholds(ms(1)), |_, _| panic!());
        let next_loss = next(timers(&sent, loss_at), ProbePhase::Handshake, 0).unwrap();
        assert_eq!(next_loss.action, DetectLoss);
        assert_eq!(next_loss.at, Duration::from_micros(32_500));
        assert_eq!(
            sent.detect_losses(next_loss.at, rtt.loss_thresholds(ms(1)), |p, _| assert_eq!(
                p.number.get(),
                0
            )),
            None
        );
        assert_eq!(sent.outstanding().len(), 1, "padding is still in flight");
        assert_eq!(next(timers(&sent, None), ProbePhase::Handshake, 0), None);

        sent.record_ack_eliciting_send(packet(3, 40)).unwrap();
        assert_eq!(
            next(timers(&sent, None), ProbePhase::Handshake, 0),
            expected(Handshake, 100, Probe)
        );
        sent.apply_validated_ack(&ack(3), |_| {}).unwrap();
        assert_eq!(next(timers(&sent, None), ProbePhase::Handshake, 0), None);
    }

    #[test]
    fn backoff_is_shared_and_only_resets_on_progress_after_validation() {
        let timers = RecoveryTimers {
            initial: send(0),
            handshake: send(5),
            ..RecoveryTimers::default()
        };
        let mut backoff = ProbeBackoff::default();
        assert_eq!(
            next(timers, ProbePhase::Handshake, backoff.exponent()),
            expected(Initial, 60, Probe)
        );
        assert_eq!(
            backoff.exponent(),
            0,
            "selection alone does not count as a send"
        );
        backoff.probe_sent();
        let after_initial_retired = RecoveryTimers {
            initial: SpaceTimers::default(),
            ..timers
        };
        assert_eq!(
            next(
                after_initial_retired,
                ProbePhase::Handshake,
                backoff.exponent()
            ),
            expected(Handshake, 125, Probe)
        );
        backoff.acknowledged(false, true);
        assert_eq!(backoff.exponent(), 1, "duplicate ACK does not reset");
        backoff.acknowledged(true, false);
        assert_eq!(backoff.exponent(), 1, "client awaits address validation");
        backoff.acknowledged(true, true);
        assert_eq!(
            next(
                after_initial_retired,
                ProbePhase::Handshake,
                backoff.exponent()
            ),
            expected(Handshake, 65, Probe)
        );
    }

    #[test]
    fn discarded_handshake_spaces_reset_backoff_and_the_counter_cannot_wrap() {
        for space in [Initial, Handshake] {
            let mut backoff = ProbeBackoff {
                consecutive: u32::MAX,
            };
            backoff.probe_sent();
            assert_eq!(backoff.exponent(), u32::MAX);
            backoff.keys_discarded(ApplicationData);
            assert_eq!(
                backoff.exponent(),
                u32::MAX,
                "key update does not discard the number space"
            );
            backoff.keys_discarded(space);
            assert_eq!(backoff.exponent(), 0);
        }
    }

    #[test]
    fn timer_granularity_backoff_and_overflow_do_not_wrap() {
        let t = RecoveryTimers {
            initial: send(0),
            ..RecoveryTimers::default()
        };
        let with_backoff = |count| {
            t.next_deadline(
                Duration::ZERO,
                &RttEstimator::new(Duration::ZERO),
                ms(1),
                ProbePhase::Handshake,
                count,
            )
        };
        assert_eq!(with_backoff(0), expected(Initial, 1, Probe));
        assert_eq!(with_backoff(32), expected(Initial, 1 << 32, Probe));
        assert_eq!(with_backoff(u32::MAX), None);
        let extreme = RecoveryTimers {
            initial: SpaceTimers {
                loss_at: None,
                last_ack_eliciting_send: Some(Duration::MAX),
            },
            ..RecoveryTimers::default()
        };
        assert_eq!(next(extreme, ProbePhase::Handshake, 0), None);
    }
}

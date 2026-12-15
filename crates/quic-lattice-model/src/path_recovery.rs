//! Drive the portable recovery models from a validated ACK event.

use core::time::Duration;

use crate::{
    AckDelayPolicy, AckRange, ApplyAckError, LossAssessment, PacketNumberSpace, ProbeBackoff,
    ProbePhase, RecoveryDeadline, RecoveryTimers, RttEstimator, RttSample, SentPacket, SentPackets,
    SpaceTimers,
};

/// Timing and address validation inputs for one authenticated ACK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckEvent {
    /// Time at which recovery processes the ACK, in the journal's clock epoch.
    pub now: Duration,
    /// Receipt time in the same epoch, after accounting for local deferral
    /// if appropriate. Must not be later than `now`.
    pub received_at: Duration,
    /// The decoded peer-reported acknowledgment delay.
    pub ack_delay: Duration,
    /// How to treat the peer-reported delay at this handshake stage.
    pub delay_policy: AckDelayPolicy,
    /// The peer is known to have validated the local address.
    pub peer_validated_local_address: bool,
}

/// Recovery information from the ACK's number space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AckRecovery {
    /// Newly accepted RTT sample, if the retained metadata makes it eligible.
    pub sample: Option<RttSample>,
    /// Updated timer inputs for this space, after processing ACKs and losses.
    pub timers: SpaceTimers,
}

/// Shared recovery estimates for a connection using one active network path.
///
/// Send journals remain scoped to packet number spaces. The driver authenticates
/// ACKs and supplies active-path journals with exact history or equivalent
/// validation of skipped numbers; this
/// state does not infer a path from packet numbers or sample a different path.
/// It does not own sockets, check keys, or retransmit frames.
#[derive(Debug)]
pub struct PathRecovery {
    rtt: RttEstimator,
    backoff: ProbeBackoff,
    granularity: Duration,
}

impl PathRecovery {
    /// Starts with the supplied estimates and timer resolution.
    pub fn new(rtt: RttEstimator, granularity: Duration) -> Self {
        Self {
            rtt,
            backoff: ProbeBackoff::default(),
            granularity,
        }
    }

    /// The current per-path RTT estimate.
    pub const fn rtt(&self) -> &RttEstimator {
        &self.rtt
    }

    /// Counts a single completed probe round, shared by all number spaces.
    pub fn probe_sent(&mut self) {
        self.backoff.probe_sent();
    }

    /// Resets backoff when Initial or Handshake keys are discarded. The
    /// driver must separately remove that space's journal and timer inputs.
    pub fn keys_discarded(&mut self, space: PacketNumberSpace) {
        self.backoff.keys_discarded(space);
    }

    /// Selects the next action from the driver's up-to-date space timers.
    pub fn next_deadline(
        &self,
        timers: RecoveryTimers,
        now: Duration,
        phase: ProbePhase,
    ) -> Option<RecoveryDeadline> {
        timers.next_deadline(
            now,
            &self.rtt,
            self.granularity,
            phase,
            self.backoff.exponent(),
        )
    }

    /// Re-evaluates one space on a loss timeout with the current path RTT.
    /// This is not a PTO event: it does not increment probe backoff.
    pub fn assess_losses(
        &self,
        journal: &mut SentPackets,
        now: Duration,
        on_lost: impl FnMut(SentPacket, LossAssessment),
    ) -> SpaceTimers {
        let loss_at =
            journal.detect_losses(now, self.rtt.loss_thresholds(self.granularity), on_lost);
        SpaceTimers::from_journal(journal, loss_at)
    }

    /// Applies a verified ACK to one active-path journal, updates RTT and
    /// checks for loss in that space using the updated estimate. A newly
    /// acknowledged packet is never also reported as lost by this event.
    ///
    /// The journal handles retained in-flight metadata only; the driver can
    /// use its own send history for untracked ACK-only or already lost packets.
    /// The driver refreshes other spaces' loss deadlines after RTT changes.
    /// No state is updated if the range shape or send watermark is rejected.
    pub fn receive_ack(
        &mut self,
        journal: &mut SentPackets,
        ranges: impl Iterator<Item = AckRange> + Clone,
        event: AckEvent,
        mut on_acked: impl FnMut(SentPacket),
        on_lost: impl FnMut(SentPacket, LossAssessment),
    ) -> Result<AckRecovery, ApplyAckError> {
        let mut newly_acked = false;
        let evidence = journal.apply_ack_with_evidence(ranges, |packet| {
            newly_acked = true;
            on_acked(packet);
        })?;
        let sample = if event.received_at <= event.now {
            RttSample::from_ack(
                event.received_at,
                evidence.largest_newly_acked.map(|packet| packet.sent_at),
                evidence.newly_acked_ack_eliciting,
            )
        } else {
            None
        };
        if let Some(sample) = sample {
            self.rtt
                .observe(sample, event.ack_delay, event.delay_policy);
        }
        self.backoff
            .acknowledged(newly_acked, event.peer_validated_local_address);
        Ok(AckRecovery {
            sample,
            timers: self.assess_losses(journal, event.now, on_lost),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PacketNumber, RecoveryAction};

    fn ms(value: u64) -> Duration {
        Duration::from_millis(value)
    }

    fn send(number: u64, sent_at: u64) -> SentPacket {
        SentPacket {
            number: PacketNumber::new(number).unwrap(),
            sent_at: ms(sent_at),
        }
    }

    fn ack(smallest: u64, largest: u64) -> impl Iterator<Item = AckRange> + Clone {
        [AckRange { smallest, largest }].into_iter()
    }

    fn event(now: u64) -> AckEvent {
        AckEvent {
            now: ms(now),
            received_at: ms(now),
            ack_delay: Duration::ZERO,
            delay_policy: AckDelayPolicy::Ignore,
            peer_validated_local_address: true,
        }
    }

    #[test]
    fn one_ack_updates_rtt_then_selects_loss_before_pto() {
        let mut path = PathRecovery::new(RttEstimator::default(), ms(1));
        let mut journal = SentPackets::new(2);
        journal.record_ack_eliciting_send(send(0, 9)).unwrap();
        journal.record_ack_eliciting_send(send(1, 10)).unwrap();
        let event = event(26);
        let result = path
            .receive_ack(
                &mut journal,
                ack(1, 1),
                event,
                |p| assert_eq!(p.number.get(), 1),
                |_, _| panic!(),
            )
            .unwrap();
        assert_eq!(result.sample.unwrap().elapsed(), ms(16));
        assert_eq!(
            result.timers.loss_at,
            Some(ms(27)),
            "loss threshold must use the new RTT"
        );
        let deadline = path
            .next_deadline(
                RecoveryTimers {
                    handshake: result.timers,
                    ..RecoveryTimers::default()
                },
                event.now,
                ProbePhase::Handshake,
            )
            .unwrap();
        assert_eq!(
            (deadline.action, deadline.space, deadline.at),
            (
                RecoveryAction::DetectLoss,
                PacketNumberSpace::Handshake,
                ms(27)
            )
        );
        let mut lost = None;
        let timers = path.assess_losses(&mut journal, deadline.at, |p, why| {
            lost = Some((p.number.get(), why));
        });
        assert_eq!(lost, Some((0, LossAssessment::TimeThreshold)));
        assert_eq!(timers, SpaceTimers::default());
    }

    #[test]
    fn invalid_ack_and_duplicate_ack_do_not_reset_probe_backoff_or_rtt() {
        let mut path = PathRecovery::new(RttEstimator::new(ms(20)), ms(1));
        let mut journal = SentPackets::new(2);
        journal.record_ack_eliciting_send(send(0, 10)).unwrap();
        path.probe_sent();
        let initial = path.rtt;
        assert_eq!(
            path.receive_ack(
                &mut journal,
                ack(1, 1),
                event(25),
                |_| panic!(),
                |_, _| panic!()
            ),
            Err(ApplyAckError::BeyondLastSend)
        );
        assert_eq!(path.rtt, initial);
        assert_eq!(path.backoff.exponent(), 1);
        let mut pending = event(25);
        pending.peer_validated_local_address = false;
        path.receive_ack(&mut journal, ack(0, 0), pending, |_| {}, |_, _| panic!())
            .unwrap();
        assert_eq!(path.backoff.exponent(), 1);
        let initial = path.rtt;
        let result = path
            .receive_ack(
                &mut journal,
                ack(0, 0),
                event(35),
                |_| panic!(),
                |_, _| panic!(),
            )
            .unwrap();
        assert_eq!(result.sample, None);
        assert_eq!(path.rtt, initial);
        assert_eq!(path.backoff.exponent(), 1);
    }

    #[test]
    fn a_fresh_ack_clears_backoff_and_is_not_reported_as_lost() {
        let mut path = PathRecovery::new(RttEstimator::new(ms(20)), ms(1));
        let mut journal = SentPackets::new(3);
        for n in 0..=2 {
            journal.record_ack_eliciting_send(send(n, n)).unwrap();
        }
        path.probe_sent();
        let mut acked = [0, 1, 2].into_iter();
        let result = path
            .receive_ack(
                &mut journal,
                ack(0, 2),
                event(500),
                |p| assert_eq!(Some(p.number.get()), acked.next()),
                |_, _| panic!("the ACK acknowledges the entire range"),
            )
            .unwrap();
        assert_eq!(acked.next(), None);
        assert_eq!(path.backoff.exponent(), 0);
        assert_eq!(result.timers, SpaceTimers::default());
    }
}

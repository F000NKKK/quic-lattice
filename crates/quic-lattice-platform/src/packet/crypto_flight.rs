use core::{fmt, time::Duration};

use quic_lattice_model::{
    AckEvidence, AckRange, ApplyAckError, LossAssessment, LossThresholds, PacketNumber,
    PacketNumberSpace, PacketNumberWidth, PacketNumbers, PathAmplification, RecordSendError,
    RecoveryAction, RecoveryDeadline, RetainedCrypto, SentPacket, SentPacketReservation,
    SentPackets, SpaceTimers, VarInt,
};
use quic_lattice_wire::{AckFrameEncoder, FrameError, FrameRef, V1LongPrefix, V1PacketKind};

use super::{
    CryptoLongPacketError, HandshakeAckError, InitialAckSender, LongAckPacketError,
    LongPacketSealing, OpenedLongPacket, SentCryptoLong, TrackedCryptoLong, TrackedCryptoLongError,
    TrackedHandshakeAck, TrackedLongAck, seal_handshake_ack_v1_long, seal_initial_ack_v1_long,
    seal_tracked_crypto_v1_long,
};

/// A protected long packet cannot acknowledge this flight.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoFlightAckError {
    /// Packet and retained sends are in distinct packet number spaces.
    WrongSpace,
    /// An encoded frame is malformed.
    Frame(FrameError),
    /// The CRYPTO receive path does not process this frame.
    UnexpectedFrame,
    /// A frame acknowledges a number this flight did not send.
    Ack(ApplyAckError),
}

impl fmt::Display for CryptoFlightAckError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSpace => out.write_str("QUIC ACK belongs to a different flight"),
            Self::Frame(error) => fmt::Display::fmt(error, out),
            Self::UnexpectedFrame => out.write_str("unexpected frame in QUIC CRYPTO flight"),
            Self::Ack(error) => write!(out, "QUIC flight refused ACK: {error:?}"),
        }
    }
}

impl std::error::Error for CryptoFlightAckError {}

/// Exact send and CRYPTO range history for one Initial or Handshake space.
///
/// The driver retains original TLS bytes. This bounded history borrows neither
/// packet contents nor retransmission storage, and never schedules a resend.
pub struct CryptoSendFlight {
    space: V1PacketKind,
    sent: SentPackets,
    ranges: Vec<SentCryptoLong>,
}

impl CryptoSendFlight {
    /// Reserve bounded send and skipped-number history for Initial.
    pub fn initial(capacity: usize, gap_capacity: usize) -> Self {
        Self::new(V1PacketKind::Initial, capacity, gap_capacity)
    }

    /// Reserve bounded send and skipped-number history for Handshake.
    pub fn handshake(capacity: usize, gap_capacity: usize) -> Self {
        Self::new(V1PacketKind::Handshake, capacity, gap_capacity)
    }

    fn new(space: V1PacketKind, capacity: usize, gap_capacity: usize) -> Self {
        Self {
            space,
            sent: SentPackets::with_exact_history(capacity, gap_capacity),
            ranges: Vec::with_capacity(capacity),
        }
    }

    #[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
    pub(crate) const fn packet_kind(&self) -> V1PacketKind {
        self.space
    }

    /// Protect a CRYPTO datagram with the selected space's allocator and keys.
    /// The path budget is shared with other spaces on the same path.
    pub fn seal<'packet, 'state, P: LongPacketSealing>(
        &'state mut self,
        prefix: &V1LongPrefix<'_>,
        width: PacketNumberWidth,
        chunk: (VarInt, &[u8]),
        (numbers, path): (&mut PacketNumbers, &'state mut PathAmplification),
        sent_at: Duration,
        (output, protection): (&'packet mut [u8], &P),
    ) -> Result<RecoverableCryptoLong<'packet, 'state>, TrackedCryptoLongError<P::Error>> {
        if self.space != prefix.kind() {
            return Err(TrackedCryptoLongError::Packet(
                CryptoLongPacketError::WrongSpace,
            ));
        }
        let packet = seal_tracked_crypto_v1_long(
            prefix,
            width,
            chunk,
            (numbers, &mut self.sent, path),
            sent_at,
            output,
            protection,
        )?;
        Ok(RecoverableCryptoLong {
            packet,
            ranges: &mut self.ranges,
        })
    }

    /// Seal original output or a range selected for retransmission directly
    /// from this space's retained TLS bytes. A missing range or wrong space
    /// fails before consuming a packet number, buffer, or path allowance.
    /// The driver's per-connection owner must supply its own retained output.
    pub fn seal_retained<'packet, 'state, P: LongPacketSealing>(
        &'state mut self,
        prefix: &V1LongPrefix<'_>,
        width: PacketNumberWidth,
        (retained, offset, len): (&RetainedCrypto<'_>, VarInt, usize),
        state: (&mut PacketNumbers, &'state mut PathAmplification),
        sent_at: Duration,
        output: (&'packet mut [u8], &P),
    ) -> Result<RecoverableCryptoLong<'packet, 'state>, TrackedCryptoLongError<P::Error>> {
        if !matches!(
            (self.space, retained.space()),
            (V1PacketKind::Initial, PacketNumberSpace::Initial)
                | (V1PacketKind::Handshake, PacketNumberSpace::Handshake)
        ) {
            return Err(TrackedCryptoLongError::Packet(
                CryptoLongPacketError::WrongSpace,
            ));
        }
        let bytes = retained
            .range(offset, len)
            .ok_or(TrackedCryptoLongError::Packet(
                CryptoLongPacketError::RetainedRange,
            ))?;
        self.seal(prefix, width, (offset, bytes), state, sent_at, output)
    }

    /// Prepare a protected ACK in this same bounded Handshake send history.
    /// No outstanding CRYPTO slot or PTO obligation is created.
    pub fn seal_handshake_ack<'packet, 'state, P: LongPacketSealing>(
        &'state mut self,
        prefix: &V1LongPrefix<'_>,
        width: PacketNumberWidth,
        ack: &AckFrameEncoder<'_>,
        (numbers, path): (&mut PacketNumbers, &'state mut PathAmplification),
        sent_at: Duration,
        (output, protection): (&'packet mut [u8], &P),
    ) -> Result<TrackedHandshakeAck<'packet, 'state>, HandshakeAckError<P::Error>> {
        if self.space != V1PacketKind::Handshake {
            return Err(HandshakeAckError::WrongSpace);
        }
        seal_handshake_ack_v1_long(
            prefix,
            width,
            ack,
            (numbers, &mut self.sent, path),
            sent_at,
            output,
            protection,
        )
    }

    /// Prepare a role-appropriate Initial ACK in the same exact history.
    /// A padded ACK occupies a flight slot but has no CRYPTO range.
    pub fn seal_initial_ack<'packet, 'state, P: LongPacketSealing>(
        &'state mut self,
        prefix: &V1LongPrefix<'_>,
        mode: (PacketNumberWidth, InitialAckSender),
        ack: &AckFrameEncoder<'_>,
        (numbers, path): (&mut PacketNumbers, &'state mut PathAmplification),
        sent_at: Duration,
        (output, protection): (&'packet mut [u8], &P),
    ) -> Result<TrackedLongAck<'packet, 'state>, LongAckPacketError<P::Error>> {
        if self.space != V1PacketKind::Initial {
            return Err(LongAckPacketError::WrongSpace);
        }
        seal_initial_ack_v1_long(
            prefix,
            mode,
            ack,
            (numbers, &mut self.sent, path),
            sent_at,
            output,
            protection,
        )
    }

    /// Allow a confirmed standalone ACK-only packet to advance this space's
    /// exact history without an outstanding CRYPTO range or a PTO obligation.
    /// The caller still reserves path allowance for the full control datagram
    /// and commits only after UDP accepts the send.
    pub fn reserve_ack_only(
        &mut self,
        packet: SentPacket,
    ) -> Result<SentPacketReservation<'_>, RecordSendError> {
        self.sent.reserve_ack_only_send(packet)
    }

    /// Timestamp anchor for the space's outstanding ACK-eliciting sends.
    pub const fn last_ack_eliciting_send(&self) -> Option<Duration> {
        self.sent.last_ack_eliciting_send()
    }

    /// Read the timer inputs for this flight using its latest loss assessment.
    pub const fn space_timers(&self, loss_at: Option<Duration>) -> SpaceTimers {
        SpaceTimers::from_journal(&self.sent, loss_at)
    }

    /// Choose the oldest still-needed CRYPTO range for a due PTO in this flight.
    ///
    /// Pass the driver's current deadline and a filter that checks this
    /// route's retained, unacknowledged bytes. This does not mark loss,
    /// allocate a packet number, or reserve path allowance. The journal must
    /// have room for the original and the probe concurrently. Advance shared
    /// PTO backoff only once the socket has accepted the probe.
    pub fn due_probe_range(
        &self,
        deadline: RecoveryDeadline,
        now: Duration,
        mut eligible: impl FnMut(SentCryptoLong) -> bool,
    ) -> Option<SentCryptoLong> {
        if deadline.action != RecoveryAction::Probe
            || now < deadline.at
            || !matches!(
                (self.space, deadline.space),
                (V1PacketKind::Initial, PacketNumberSpace::Initial)
                    | (V1PacketKind::Handshake, PacketNumberSpace::Handshake)
            )
            || !self.sent.can_record_in_flight()
        {
            return None;
        }
        self.ranges.iter().copied().find(|&range| eligible(range))
    }

    /// Apply authenticated ACK ranges from this space, reporting only newly
    /// acknowledged outstanding ranges. Invalid ACKs change neither history.
    pub fn apply_ack(
        &mut self,
        ranges: impl Iterator<Item = AckRange> + Clone,
        mut on_acked: impl FnMut(SentCryptoLong),
    ) -> Result<AckEvidence, ApplyAckError> {
        let mut lookup = RangeLookup::new(&self.ranges);
        let evidence = self.sent.apply_ack_with_evidence(ranges, |packet| {
            if let Some(range) = lookup.next(packet.number) {
                on_acked(range);
            }
        })?;
        if lookup.removed {
            self.keep_outstanding();
        }
        Ok(evidence)
    }

    /// Apply ACKs from one authenticated, newly admitted long packet.
    ///
    /// Driver must reject duplicates before calling. The complete payload's
    /// frame types, encoding and all ACK ranges are checked without mutation
    /// before the first range or RTT notification. CRYPTO delivery is separate.
    pub fn apply_packet_acks(
        &mut self,
        packet: &OpenedLongPacket<'_>,
        mut on_acked: impl FnMut(SentCryptoLong),
        mut on_evidence: impl FnMut(AckEvidence),
    ) -> Result<(), CryptoFlightAckError> {
        if packet.kind() != self.space {
            return Err(CryptoFlightAckError::WrongSpace);
        }
        let mut bytes = packet.payload();
        let mut saw_ack = false;
        while !bytes.is_empty() {
            let (frame, remaining) = FrameRef::parse(bytes).map_err(CryptoFlightAckError::Frame)?;
            match frame {
                FrameRef::Ack(ack) => {
                    self.sent
                        .validate_ack(ack.ranges())
                        .map_err(CryptoFlightAckError::Ack)?;
                    saw_ack = true;
                }
                FrameRef::Crypto { .. } | FrameRef::Ping | FrameRef::Padding { .. } => {}
                _ => return Err(CryptoFlightAckError::UnexpectedFrame),
            }
            bytes = remaining;
        }
        if saw_ack {
            bytes = packet.payload();
            while !bytes.is_empty() {
                let (frame, remaining) =
                    FrameRef::parse(bytes).expect("preflighted immutable packet");
                if let FrameRef::Ack(ack) = frame {
                    let evidence = self
                        .apply_ack(ack.ranges(), &mut on_acked)
                        .expect("ACK admission only depends on the unchanged send history");
                    on_evidence(evidence);
                }
                bytes = remaining;
            }
        }
        Ok(())
    }

    /// Remove newly lost sends and report their exact CRYPTO ranges in send
    /// order, so the driver can select the retained bytes for a new number.
    pub fn detect_losses(
        &mut self,
        now: Duration,
        thresholds: LossThresholds,
        mut on_lost: impl FnMut(SentCryptoLong, LossAssessment),
    ) -> Option<Duration> {
        let mut lookup = RangeLookup::new(&self.ranges);
        let deadline = self.sent.detect_losses(now, thresholds, |packet, cause| {
            if let Some(range) = lookup.next(packet.number) {
                on_lost(range, cause);
            }
        });
        if lookup.removed {
            self.keep_outstanding();
        }
        deadline
    }

    fn keep_outstanding(&mut self) {
        let mut remaining = self.sent.outstanding().peekable();
        self.ranges.retain(|range| {
            while remaining
                .peek()
                .is_some_and(|packet| packet.number < range.number)
            {
                remaining.next();
            }
            if remaining
                .peek()
                .is_some_and(|packet| packet.number == range.number)
            {
                remaining.next();
                true
            } else {
                false
            }
        });
    }
}

/// Both shared recovery callbacks are in ascending order. Walk one slice,
/// without searching or shifting the range table for each notification.
struct RangeLookup<'a> {
    ranges: &'a [SentCryptoLong],
    removed: bool,
}

impl<'a> RangeLookup<'a> {
    fn new(ranges: &'a [SentCryptoLong]) -> Self {
        Self {
            ranges,
            removed: false,
        }
    }

    fn next(&mut self, number: PacketNumber) -> Option<SentCryptoLong> {
        while let Some((head, tail)) = self.ranges.split_first() {
            if head.number > number {
                break; // A padded ACK has no TLS range.
            }
            self.ranges = tail;
            if head.number == number {
                self.removed = true;
                return Some(*head);
            }
        }
        None
    }
}

/// Sealed datagram with path, packet and range reservations held together.
#[must_use = "commit only after UDP accepts the whole datagram"]
pub struct RecoverableCryptoLong<'packet, 'state> {
    packet: TrackedCryptoLong<'packet, 'state>,
    ranges: &'state mut Vec<SentCryptoLong>,
}

impl RecoverableCryptoLong<'_, '_> {
    /// Bytes to submit as one atomic UDP send.
    pub const fn as_bytes(&self) -> &[u8] {
        self.packet.as_bytes()
    }

    /// Commit only after UDP acceptance. Dropping a definitely unsent draft
    /// leaves no outstanding entry, and its number is never reused.
    pub fn commit(self) -> SentCryptoLong {
        let range = self.packet.commit();
        // Reserving its journal slot also guarantees this parallel slot.
        debug_assert!(self.ranges.len() < self.ranges.capacity());
        self.ranges.push(range);
        range
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io};

    #[derive(Default)]
    struct Probe(Cell<usize>);

    impl LongPacketSealing for Probe {
        type Error = io::Error;

        fn sample_len(&self) -> usize {
            16
        }
        fn tag_len(&self) -> usize {
            16
        }
        fn seal_payload(
            &self,
            _: PacketNumber,
            _: &[u8],
            _: &mut [u8],
            _: &mut [u8],
        ) -> io::Result<()> {
            self.0.set(self.0.get() + 1);
            Ok(())
        }
        fn protect_header(&self, _: &[u8], _: &mut u8, _: &mut [u8]) -> io::Result<()> {
            Ok(())
        }
    }

    fn ack(first: u64, last: u64) -> AckRange {
        AckRange {
            smallest: first,
            largest: last,
        }
    }

    #[test]
    fn retained_ranges_refuse_the_wrong_space_and_missing_bytes_before_admission() {
        let prefix = V1LongPrefix::new(V1PacketKind::Initial, b"server", b"client", &[]).unwrap();
        let same = RetainedCrypto::new(
            PacketNumberSpace::Initial,
            VarInt::new(50).unwrap(),
            b"abcdef",
        )
        .unwrap();
        let other = RetainedCrypto::new(
            PacketNumberSpace::Handshake,
            VarInt::new(50).unwrap(),
            b"uvwxyz",
        )
        .unwrap();
        let mut flight = CryptoSendFlight::initial(1, 0);
        let mut numbers = PacketNumbers::new();
        let mut budget = PathAmplification::unvalidated();
        budget.receive_attributed(800);
        let credit = budget.remaining();
        let mut output = [0xA5; 1200];
        let probe = Probe::default();

        for (retained, offset, len, wrong_space) in [
            (&other, 50, 1, true),
            (&same, 49, 1, false),
            (&same, 53, 4, false),
            (&same, 50, 0, false),
        ] {
            let result = flight.seal_retained(
                &prefix,
                PacketNumberWidth::Two,
                (retained, VarInt::new(offset).unwrap(), len),
                (&mut numbers, &mut budget),
                Duration::ZERO,
                (&mut output, &probe),
            );
            assert!(match result {
                Err(TrackedCryptoLongError::Packet(CryptoLongPacketError::WrongSpace)) =>
                    wrong_space,
                Err(TrackedCryptoLongError::Packet(CryptoLongPacketError::RetainedRange)) =>
                    !wrong_space,
                Ok(packet) => {
                    drop(packet);
                    false
                }
                _ => false,
            });
            assert_eq!(output, [0xA5; 1200]);
            assert_eq!(budget.remaining(), credit);
            assert_eq!(flight.last_ack_eliciting_send(), None);
            assert_eq!(probe.0.get(), 0);
        }

        let sent = flight
            .seal_retained(
                &prefix,
                PacketNumberWidth::Two,
                (&same, VarInt::new(53).unwrap(), 3),
                (&mut numbers, &mut budget),
                Duration::ZERO,
                (&mut output, &probe),
            )
            .unwrap()
            .commit();
        assert_eq!((sent.number.get(), sent.offset.get(), sent.len), (0, 53, 3));
        assert_eq!(probe.0.get(), 1);
    }

    #[test]
    fn preflights_every_ack_and_frame_before_retiring_a_range() {
        let prefix = V1LongPrefix::new(V1PacketKind::Handshake, b"server", b"client", &[]).unwrap();
        let mut flight = CryptoSendFlight::handshake(1, 0);
        let mut numbers = PacketNumbers::new();
        let mut budget = PathAmplification::unvalidated();
        budget.receive_attributed(800);
        let mut output = [0; 1200];
        let probe = Probe::default();
        let prior = flight
            .seal(
                &prefix,
                PacketNumberWidth::Two,
                (VarInt::ZERO, b"abcd"),
                (&mut numbers, &mut budget),
                Duration::ZERO,
                (&mut output, &probe),
            )
            .unwrap()
            .commit();
        let only_valid = [2, 0, 0, 0, 0];
        let valid_then_unsent = [2, 0, 0, 0, 0, 2, 1, 0, 0, 0];
        let valid_then_truncated = [2, 0, 0, 0, 0, 2];
        let valid_then_illegal = [2, 0, 0, 0, 0, 0x1e];
        let packet = |kind, payload| OpenedLongPacket {
            kind,
            number: PacketNumber::new(0).unwrap(),
            header: &[],
            payload,
        };
        for (incoming, expected) in [
            (
                packet(V1PacketKind::Initial, &only_valid),
                CryptoFlightAckError::WrongSpace,
            ),
            (
                packet(V1PacketKind::Handshake, &valid_then_unsent),
                CryptoFlightAckError::Ack(ApplyAckError::BeyondLastSend),
            ),
            (
                packet(V1PacketKind::Handshake, &valid_then_truncated),
                CryptoFlightAckError::Frame(FrameError::Truncated),
            ),
            (
                packet(V1PacketKind::Handshake, &valid_then_illegal),
                CryptoFlightAckError::UnexpectedFrame,
            ),
        ] {
            assert_eq!(
                flight.apply_packet_acks(&incoming, |_| unreachable!(), |_| unreachable!()),
                Err(expected)
            );
            assert_eq!(flight.ranges, [prior], "no partial range retirement");
            assert_eq!(
                flight.sent.largest_acked(),
                None,
                "no partial ACK watermark"
            );
        }
        let repeated = [2, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0];
        let mut acked = Vec::new();
        let mut reported = Vec::new();
        flight
            .apply_packet_acks(
                &packet(V1PacketKind::Handshake, &repeated),
                |range| acked.push(range),
                |evidence| reported.push(evidence),
            )
            .unwrap();
        assert_eq!(acked, [prior]);
        assert_eq!(reported.len(), 2);
        assert!(reported[0].newly_acked_ack_eliciting);
        assert_eq!(reported[1], AckEvidence::default());
        assert_eq!(flight.sent.largest_acked().unwrap().get(), 0);
    }

    #[test]
    fn padded_ack_remains_in_flight_without_hiding_acked_crypto_range() {
        let prefix = V1LongPrefix::new(V1PacketKind::Initial, b"server", b"client", &[]).unwrap();
        let mut flight = CryptoSendFlight::initial(2, 0);
        let mut numbers = PacketNumbers::new();
        let mut budget = PathAmplification::unvalidated();
        budget.receive_attributed(800);
        let mut output = [0; 1200];
        let probe = Probe::default();
        let acks = [ack(0, 0)];
        let encoded = AckFrameEncoder::new(&acks, VarInt::ZERO, None).unwrap();
        flight
            .seal_initial_ack(
                &prefix,
                (PacketNumberWidth::Two, InitialAckSender::Client),
                &encoded,
                (&mut numbers, &mut budget),
                Duration::ZERO,
                (&mut output, &probe),
            )
            .unwrap()
            .commit();
        assert_eq!(flight.last_ack_eliciting_send(), None);
        let sent = flight
            .seal(
                &prefix,
                PacketNumberWidth::Two,
                (VarInt::ZERO, b"abc"),
                (&mut numbers, &mut budget),
                Duration::ZERO,
                (&mut output, &probe),
            )
            .unwrap()
            .commit();
        flight
            .apply_ack([ack(1, 1)].into_iter(), |range| assert_eq!(range, sent))
            .unwrap();
        assert_eq!(flight.sent.outstanding().len(), 1);
        assert!(flight.ranges.is_empty());
        assert_eq!(flight.last_ack_eliciting_send(), None);
        let rtt = Duration::from_millis(8);
        let thresholds = LossThresholds::from_rtt(rtt, rtt, Duration::from_millis(1));
        assert_eq!(
            flight.detect_losses(Duration::from_millis(9), thresholds, |_, _| unreachable!()),
            None
        );
        assert_eq!(flight.sent.outstanding().len(), 0);
    }

    #[test]
    fn separate_space_and_cancelled_draft_do_not_create_recoverable_ranges() {
        let initial = V1LongPrefix::new(V1PacketKind::Initial, b"server", b"client", &[]).unwrap();
        let handshake =
            V1LongPrefix::new(V1PacketKind::Handshake, b"server", b"client", &[]).unwrap();
        let mut flight = CryptoSendFlight::handshake(1, 1);
        let mut numbers = PacketNumbers::new();
        let mut budget = PathAmplification::unvalidated();
        budget.receive_attributed(800);
        let mut output = [0x5a; 1200];
        let probe = Probe::default();
        assert!(matches!(
            flight.seal(
                &initial,
                PacketNumberWidth::Two,
                (VarInt::ZERO, b"a"),
                (&mut numbers, &mut budget),
                Duration::ZERO,
                (&mut output, &probe)
            ),
            Err(TrackedCryptoLongError::Packet(
                CryptoLongPacketError::WrongSpace
            ))
        ));
        assert_eq!(probe.0.get(), 0);
        assert_eq!(numbers.peek().unwrap().get(), 0);
        assert_eq!(output, [0x5a; 1200]);
        {
            let unsent = flight
                .seal(
                    &handshake,
                    PacketNumberWidth::Two,
                    (VarInt::ZERO, b"a"),
                    (&mut numbers, &mut budget),
                    Duration::ZERO,
                    (&mut output, &probe),
                )
                .unwrap();
            assert!(unsent.as_bytes().len() < 1200);
        }
        assert_eq!(budget.remaining(), Some(2400));
        assert!(flight.ranges.is_empty());
        assert_eq!(flight.last_ack_eliciting_send(), None);
        let receipt = flight
            .seal(
                &handshake,
                PacketNumberWidth::Two,
                (VarInt::ZERO, b"a"),
                (&mut numbers, &mut budget),
                Duration::ZERO,
                (&mut output, &probe),
            )
            .unwrap()
            .commit();
        assert_eq!(receipt.number.get(), 1);
        assert_eq!(
            flight.apply_ack([ack(0, 1)].into_iter(), |_| unreachable!()),
            Err(ApplyAckError::AcknowledgesUnsent)
        );
        assert_eq!(flight.ranges, [receipt]);
        assert!(
            flight
                .apply_ack([ack(1, 1)].into_iter(), |range| assert_eq!(range, receipt))
                .unwrap()
                .newly_acked_ack_eliciting
        );
        assert!(flight.ranges.is_empty());
        flight
            .apply_ack([ack(1, 1)].into_iter(), |_| unreachable!())
            .unwrap();
    }

    #[test]
    fn pto_selects_a_live_crypto_range_without_retiring_it_or_declaring_loss() {
        use quic_lattice_model::{ProbePhase, RecoveryTimers, RttEstimator};
        let prefix = V1LongPrefix::new(V1PacketKind::Initial, b"server", b"client", &[]).unwrap();
        let mut flight = CryptoSendFlight::initial(2, 0);
        let mut numbers = PacketNumbers::new();
        let mut path = PathAmplification::unvalidated();
        path.receive_attributed(1200);
        let mut output = [0; 1200];
        let probe = Probe::default();
        let first = flight
            .seal(
                &prefix,
                PacketNumberWidth::Two,
                (VarInt::ZERO, b"abc"),
                (&mut numbers, &mut path),
                Duration::ZERO,
                (&mut output, &probe),
            )
            .unwrap()
            .commit();
        let timers = RecoveryTimers {
            initial: flight.space_timers(None),
            ..RecoveryTimers::default()
        };
        let deadline = timers
            .next_deadline(
                Duration::ZERO,
                &RttEstimator::new(Duration::from_millis(8)),
                Duration::from_millis(1),
                ProbePhase::Handshake,
                0,
            )
            .unwrap();
        assert_eq!(deadline.action, RecoveryAction::Probe);
        assert!(
            flight
                .due_probe_range(
                    deadline,
                    deadline.at - Duration::from_millis(1),
                    |_| panic!("early")
                )
                .is_none()
        );
        assert!(
            flight
                .due_probe_range(
                    quic_lattice_model::RecoveryDeadline {
                        space: PacketNumberSpace::Handshake,
                        ..deadline
                    },
                    deadline.at,
                    |_| panic!("wrong space")
                )
                .is_none()
        );
        assert!(
            flight
                .due_probe_range(
                    quic_lattice_model::RecoveryDeadline {
                        action: RecoveryAction::DetectLoss,
                        ..deadline
                    },
                    deadline.at,
                    |_| panic!("loss deadline")
                )
                .is_none()
        );
        assert!(
            flight
                .due_probe_range(deadline, deadline.at, |_| false)
                .is_none()
        );
        assert_eq!(
            flight.due_probe_range(deadline, deadline.at, |_| true),
            Some(first)
        );
        assert_eq!(flight.ranges, [first]);

        let retry = flight
            .seal(
                &prefix,
                PacketNumberWidth::Two,
                (first.offset, b"abc"),
                (&mut numbers, &mut path),
                deadline.at,
                (&mut output, &probe),
            )
            .unwrap()
            .commit();
        assert_eq!(retry.number.get(), first.number.get() + 1);
        assert!(
            flight
                .due_probe_range(deadline, deadline.at, |_| panic!("no room"))
                .is_none()
        );
        assert_eq!(flight.ranges, [first, retry]);
        flight
            .apply_ack([ack(1, 1)].into_iter(), |range| assert_eq!(range, retry))
            .unwrap();
        assert!(
            flight
                .due_probe_range(deadline, deadline.at, |_| false)
                .is_none()
        );
        assert_eq!(flight.ranges, [first]);
    }

    #[test]
    fn reports_exact_noncontiguous_ranges_and_retries_with_a_fresh_number() {
        let prefix = V1LongPrefix::new(V1PacketKind::Initial, b"server", b"client", &[]).unwrap();
        let mut flight = CryptoSendFlight::initial(4, 0);
        let mut numbers = PacketNumbers::new();
        let mut budget = PathAmplification::unvalidated();
        budget.receive_attributed(2000);
        let mut output = [0; 1200];
        let probe = Probe::default();
        let tls = b"abcdEFghiJKL";
        let slices = [(0, 4), (4, 2), (6, 3), (9, 3)];
        let receipts = slices.map(|(offset, len)| {
            flight
                .seal(
                    &prefix,
                    PacketNumberWidth::Two,
                    (
                        VarInt::new(offset as u64).unwrap(),
                        &tls[offset..offset + len],
                    ),
                    (&mut numbers, &mut budget),
                    Duration::ZERO,
                    (&mut output, &probe),
                )
                .unwrap()
                .commit()
        });
        let mut acked = Vec::new();
        let evidence = flight
            .apply_ack([ack(3, 3), ack(1, 1)].into_iter(), |range| {
                acked.push(range)
            })
            .unwrap();
        assert_eq!(acked, [receipts[1], receipts[3]]);
        assert_eq!(
            evidence.largest_newly_acked.unwrap().number,
            receipts[3].number
        );
        let rtt = Duration::from_millis(8);
        let thresholds = LossThresholds::from_rtt(rtt, rtt, Duration::from_millis(1));
        let mut losses = Vec::new();
        assert_eq!(
            flight.detect_losses(Duration::ZERO, thresholds, |range, reason| losses
                .push((range, reason))),
            Some(Duration::from_millis(9))
        );
        assert_eq!(losses, [(receipts[0], LossAssessment::PacketThreshold)]);
        let first = losses[0].0;
        let retained = RetainedCrypto::new(PacketNumberSpace::Initial, VarInt::ZERO, tls).unwrap();
        let retry = flight
            .seal_retained(
                &prefix,
                PacketNumberWidth::Two,
                (&retained, first.offset, first.len),
                (&mut numbers, &mut budget),
                Duration::from_millis(1),
                (&mut output, &probe),
            )
            .unwrap()
            .commit();
        assert_eq!(
            (retry.number.get(), retry.offset, retry.len),
            (4, first.offset, first.len)
        );
        assert_eq!(
            flight.detect_losses(Duration::from_millis(9), thresholds, |range, reason| losses
                .push((range, reason))),
            None
        );
        assert_eq!(losses[1], (receipts[2], LossAssessment::TimeThreshold));
        assert_eq!(flight.ranges, [retry]);
        // A late ACK for a retired packet is valid but must not retire the retry.
        flight
            .apply_ack([ack(0, 0)].into_iter(), |_| unreachable!())
            .unwrap();
        assert_eq!(flight.ranges, [retry]);
        let control = numbers.take_next().unwrap();
        flight
            .reserve_ack_only(SentPacket {
                number: control,
                sent_at: Duration::from_millis(10),
            })
            .unwrap()
            .commit();
        let control_ack = flight
            .apply_ack(
                [ack(control.get(), control.get())].into_iter(),
                |_| unreachable!(),
            )
            .unwrap();
        assert_eq!(control_ack, AckEvidence::default());
        assert_eq!(flight.ranges, [retry]);
    }
}

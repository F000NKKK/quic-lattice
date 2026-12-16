use core::{fmt, num::NonZeroUsize, time::Duration};

use quic_lattice_model::{
    PacketNumberSpace, PacketNumberWidth, PacketNumbers, PathAmplification, PathRecovery,
    ProbePhase, RecoveryTimers, RetainedCrypto, VarInt,
};
use quic_lattice_wire::{V1LongPrefix, V1PacketKind};
use tls_lattice::rustls::quic::KeyChange;

use crate::packet::{
    CryptoSendFlight, LongPacketSealing, RecoverableCryptoLong, SentCryptoLong,
    TrackedCryptoLongError,
};

/// Result of polling one route's bounded retained TLS output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LongTlsQueueProgress {
    /// One batch (possibly a key change without payload) was retained.
    Queued,
    /// TLS produced nothing at the current level.
    Idle,
    /// No slot was available. TLS was not polled.
    Backpressured,
}

/// Driver-owned Initial and Handshake TLS output for exactly one route.
///
/// At most `slots` batches of up to `bytes_per_batch` TLS bytes can be retained.
/// Keep one queue per route generation; the driver owns timer dispatch, UDP
/// sends and each flight's history. Drop the queue on retirement.
pub struct PendingLongTlsQueue {
    slots: NonZeroUsize,
    bytes_per_batch: NonZeroUsize,
    batches: Vec<PendingLongTlsOutput>,
}

impl PendingLongTlsQueue {
    /// Choose independent limits for batch count and each batch's TLS bytes.
    pub const fn new(slots: NonZeroUsize, bytes_per_batch: NonZeroUsize) -> Self {
        Self {
            slots,
            bytes_per_batch,
            batches: Vec::new(),
        }
    }

    pub(super) fn stage(
        &mut self,
        drain: impl FnOnce(usize) -> Result<Option<PendingLongTlsOutput>, PendingLongTlsOutputError>,
    ) -> Result<LongTlsQueueProgress, PendingLongTlsOutputError> {
        self.reclaim();
        if self.batches.len() == self.slots.get() {
            return Ok(LongTlsQueueProgress::Backpressured);
        }
        let Some(batch) = drain(self.bytes_per_batch.get())? else {
            return Ok(LongTlsQueueProgress::Idle);
        };
        self.batches.push(batch);
        Ok(LongTlsQueueProgress::Queued)
    }

    /// The oldest batch at this level with unsent bytes or an untaken key change.
    /// A batch awaiting its ACK does not block first sends in the next batch.
    pub fn next_batch(&mut self, space: PacketNumberSpace) -> Option<&mut PendingLongTlsOutput> {
        self.batches.iter_mut().find(|batch| {
            batch.space == space && (batch.unsent_len() != 0 || batch.key_change.is_some())
        })
    }

    /// Select a submitted range from this route and flight only if some of its
    /// bytes are still unacknowledged, including ACKs to earlier retransmissions.
    pub fn retry_batch(
        &self,
        space: PacketNumberSpace,
        lost: SentCryptoLong,
    ) -> Option<&PendingLongTlsOutput> {
        self.batches
            .iter()
            .find(|batch| batch.space == space && batch.needs_retry(lost))
    }

    /// Account for an authenticated ACK callback from the same route.
    /// Released slots can admit new output; retirement is independent per batch.
    pub fn record_ack(&mut self, space: PacketNumberSpace, receipt: SentCryptoLong) -> bool {
        let recorded = self
            .batches
            .iter_mut()
            .any(|batch| batch.record_ack(space, receipt));
        if recorded {
            self.reclaim();
        }
        recorded
    }

    /// Draft one due TLS probe using any still-needed submitted range from
    /// this route's queue, not its next batch of unsent output.
    ///
    /// The caller must pass the matching level's flight, keys and allocator,
    /// the same route's shared path and recovery, and current timers for all
    /// live spaces. Commit only after UDP accepts the whole datagram.
    pub fn seal_due_probe<'packet, 'state, P: LongPacketSealing>(
        &self,
        prefix: (&V1LongPrefix<'_>, PacketNumberWidth),
        send: (
            &'state mut CryptoSendFlight,
            &mut PacketNumbers,
            &'state mut PathAmplification,
        ),
        timer: (
            &'state mut PathRecovery,
            RecoveryTimers,
            ProbePhase,
            Duration,
        ),
        output: (&'packet mut [u8], &P),
    ) -> Result<Option<PendingLongTlsProbe<'packet, 'state>>, TrackedCryptoLongError<P::Error>>
    {
        let space = match prefix.0.kind() {
            V1PacketKind::Initial => PacketNumberSpace::Initial,
            V1PacketKind::Handshake => PacketNumberSpace::Handshake,
            V1PacketKind::ZeroRtt => return Ok(None),
        };
        seal_due_probe_from_batches((&self.batches, space), prefix, send, timer, output)
    }

    /// Retire the send history and queued CRYPTO for one discarded key level,
    /// remove its timer inputs, and reset the path's probe backoff together.
    ///
    /// Call only after the driver has confirmed key retirement for this route
    /// generation. The driver still owns receive keys, receive history and
    /// any congestion accounting. Missing flights or an untaken TLS key change
    /// at this level leave all state untouched and return false.
    pub fn retire_long_flight(
        &mut self,
        flight: &mut Option<CryptoSendFlight>,
        timers: &mut RecoveryTimers,
        recovery: &mut PathRecovery,
    ) -> bool {
        let (space, timer) = match flight.as_ref().map(CryptoSendFlight::packet_kind) {
            Some(V1PacketKind::Initial) => (PacketNumberSpace::Initial, &mut timers.initial),
            Some(V1PacketKind::Handshake) => (PacketNumberSpace::Handshake, &mut timers.handshake),
            _ => return false,
        };
        if self
            .batches
            .iter()
            .any(|batch| batch.space == space && batch.key_change.is_some())
        {
            return false;
        }
        *flight = None;
        self.batches.retain(|batch| batch.space != space);
        *timer = Default::default();
        recovery.keys_discarded(space);
        true
    }

    fn reclaim(&mut self) {
        self.batches.retain(|batch| !batch.is_reclaimable());
    }
}

/// Outbound bytes drained from one TLS level, before a possible key change.
/// The socket owner can keep this allocation for loss recovery without
/// borrowing the TLS connection or copying its plaintext into another buffer.
pub struct PendingLongTlsOutput {
    space: PacketNumberSpace,
    offset: VarInt,
    bytes: Vec<u8>,
    sent: usize,
    acked: usize,
    ack_bitmap: Box<[u8]>,
    key_change: Option<KeyChange>,
}

impl PendingLongTlsOutput {
    /// Encryption level to use for these bytes, not for the next batch.
    pub const fn space(&self) -> PacketNumberSpace {
        self.space
    }

    /// Absolute offset in this encryption level's CRYPTO stream.
    pub const fn offset(&self) -> VarInt {
        self.offset
    }

    /// The bounded queue of TLS plaintext for this level and offset.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Borrow the exact output range for sealing or retransmitting a packet.
    pub fn retained(&self) -> RetainedCrypto<'_> {
        RetainedCrypto::new(self.space, self.offset, &self.bytes)
            .expect("checked while draining TLS output")
    }

    /// Number of bytes whose first transmission the socket has not yet accepted.
    /// A zero result does not acknowledge the batch or release its retained bytes.
    pub fn unsent_len(&self) -> usize {
        self.bytes.len() - self.sent
    }

    /// Record a range reported by the authenticated ACK callback of this
    /// batch's route and flight. Returns false if the receipt does not fit
    /// this encryption level and its submitted interval.
    ///
    /// Coverage is by bytes, not packet numbers: ACKs can arrive out of
    /// order, and ACKing overlapping retries must not count bytes twice.
    pub fn record_ack(&mut self, space: PacketNumberSpace, receipt: SentCryptoLong) -> bool {
        if space != self.space {
            return false;
        }
        let Some((start, end)) = self.submitted_bounds(receipt) else {
            return false;
        };
        if self.acked == self.bytes.len() || (start == 0 && end == self.bytes.len()) {
            self.acked = self.bytes.len();
            self.ack_bitmap = Box::default();
            return true;
        }
        if self.ack_bitmap.is_empty() {
            self.ack_bitmap = vec![0; self.bytes.len().div_ceil(8)].into_boxed_slice();
        }
        for (bits, mask) in self.ack_bitmap[bitmap_range(start, end)]
            .iter_mut()
            .zip(ack_masks(start, end))
        {
            self.acked += (mask & !*bits).count_ones() as usize;
            *bits |= mask;
        }
        if self.acked == self.bytes.len() {
            self.ack_bitmap = Box::default();
        }
        true
    }

    fn submitted_bounds(&self, receipt: SentCryptoLong) -> Option<(usize, usize)> {
        if receipt.len == 0 {
            return None;
        }
        let start = receipt.offset.get().checked_sub(self.offset.get())?;
        let start = usize::try_from(start).ok()?;
        let end = start.checked_add(receipt.len)?;
        (end <= self.sent).then_some((start, end))
    }

    fn needs_retry(&self, receipt: SentCryptoLong) -> bool {
        if self.acked == self.bytes.len() {
            return false;
        }
        let Some((start, end)) = self.submitted_bounds(receipt) else {
            return false;
        };
        self.ack_bitmap.is_empty()
            || self.ack_bitmap[bitmap_range(start, end)]
                .iter()
                .zip(ack_masks(start, end))
                .any(|(&bits, mask)| bits & mask != mask)
    }

    /// The driver may release this batch after all bytes were acknowledged
    /// and it took any key change. Lost/dropped packets alone never qualify.
    pub fn is_reclaimable(&self) -> bool {
        self.acked == self.bytes.len() && self.key_change.is_none()
    }

    /// Seal at most one sequential chunk with the current path allowance.
    /// Supply the matching flight, allocator and keys for this route and level.
    /// Commit only after UDP accepts the entire datagram. Cancelling a definitely
    /// unsent draft releases its reservations without advancing the byte cursor.
    /// Use the original retained bytes for retransmission, not this cursor.
    pub fn seal_next<'packet, 'state, P: LongPacketSealing>(
        &'state mut self,
        (prefix, width): (&V1LongPrefix<'_>, PacketNumberWidth),
        limit: NonZeroUsize,
        (flight, numbers, path): (
            &'state mut CryptoSendFlight,
            &mut PacketNumbers,
            &'state mut PathAmplification,
        ),
        sent_at: Duration,
        output: (&'packet mut [u8], &P),
    ) -> Result<Option<PendingLongTlsSend<'packet, 'state>>, TrackedCryptoLongError<P::Error>> {
        let len = self.unsent_len().min(limit.get());
        if len == 0 {
            return Ok(None);
        }
        let offset = VarInt::new(self.offset.get() + self.sent as u64)
            .expect("checked while draining TLS output");
        let retained = RetainedCrypto::new(self.space, self.offset, &self.bytes)
            .expect("checked while draining TLS output");
        let packet = flight.seal_retained(
            prefix,
            width,
            (&retained, offset, len),
            (numbers, path),
            sent_at,
            output,
        )?;
        Ok(Some(PendingLongTlsSend {
            packet,
            sent: &mut self.sent,
        }))
    }

    /// Re-protect a lost range from the same route, encryption level and
    /// flight. Retry borrows only previously submitted bytes, never advances
    /// the first-transmission cursor, and consumes a fresh packet number.
    ///
    /// The caller selects the loss receipt emitted by
    /// [CryptoSendFlight::detect_losses] for this batch and commits the
    /// returned draft only after UDP accepts the entire datagram.
    pub fn seal_retry<'packet, 'state, P: LongPacketSealing>(
        &self,
        (prefix, width): (&V1LongPrefix<'_>, PacketNumberWidth),
        lost: SentCryptoLong,
        (flight, numbers, path): (
            &'state mut CryptoSendFlight,
            &mut PacketNumbers,
            &'state mut PathAmplification,
        ),
        sent_at: Duration,
        output: (&'packet mut [u8], &P),
    ) -> Result<RecoverableCryptoLong<'packet, 'state>, TrackedCryptoLongError<P::Error>> {
        let submitted = self.submitted();
        flight.seal_retained(
            prefix,
            width,
            (&submitted, lost.offset, lost.len),
            (numbers, path),
            sent_at,
            output,
        )
    }

    /// Draft one retained CRYPTO datagram for a due probe round.
    ///
    /// Provide the current loss and PTO inputs for all live spaces on this
    /// route. This batch's send anchor is refreshed from its journal.
    /// A due loss event or a probe in another space is handled by the driver.
    /// This path supports one datagram per round with the original retained
    /// bytes; it does not manufacture a PING when no such bytes are outstanding.
    pub fn seal_due_probe<'packet, 'state, P: LongPacketSealing>(
        &self,
        prefix: (&V1LongPrefix<'_>, PacketNumberWidth),
        send: (
            &'state mut CryptoSendFlight,
            &mut PacketNumbers,
            &'state mut PathAmplification,
        ),
        timer: (
            &'state mut PathRecovery,
            RecoveryTimers,
            ProbePhase,
            Duration,
        ),
        output: (&'packet mut [u8], &P),
    ) -> Result<Option<PendingLongTlsProbe<'packet, 'state>>, TrackedCryptoLongError<P::Error>>
    {
        seal_due_probe_from_batches(
            (core::slice::from_ref(self), self.space),
            prefix,
            send,
            timer,
            output,
        )
    }

    fn submitted(&self) -> RetainedCrypto<'_> {
        RetainedCrypto::new(self.space, self.offset, &self.bytes[..self.sent])
            .expect("checked while draining TLS output")
    }

    /// Take the keys for future output without changing this batch's level.
    /// 1-RTT keys alone are not proof that the peer has finished handshaking.
    pub fn take_key_change(&mut self) -> Option<KeyChange> {
        self.key_change.take()
    }
}

fn seal_due_probe_from_batches<'packet, 'state, P: LongPacketSealing>(
    (batches, space): (&[PendingLongTlsOutput], PacketNumberSpace),
    prefix: (&V1LongPrefix<'_>, PacketNumberWidth),
    (flight, numbers, path): (
        &'state mut CryptoSendFlight,
        &mut PacketNumbers,
        &'state mut PathAmplification,
    ),
    (recovery, mut timers, phase, now): (
        &'state mut PathRecovery,
        RecoveryTimers,
        ProbePhase,
        Duration,
    ),
    output: (&'packet mut [u8], &P),
) -> Result<Option<PendingLongTlsProbe<'packet, 'state>>, TrackedCryptoLongError<P::Error>> {
    let own_timers = match space {
        PacketNumberSpace::Initial => &mut timers.initial,
        PacketNumberSpace::Handshake => &mut timers.handshake,
        PacketNumberSpace::ApplicationData => return Ok(None),
    };
    *own_timers = flight.space_timers(own_timers.loss_at);
    let Some(deadline) = recovery.next_deadline(timers, now, phase) else {
        return Ok(None);
    };
    if deadline.space != space {
        return Ok(None);
    }
    let mut batch = None;
    let range = flight.due_probe_range(deadline, now, |range| {
        batch = batches
            .iter()
            .find(|batch| batch.space == space && batch.needs_retry(range));
        batch.is_some()
    });
    let (Some(range), Some(batch)) = (range, batch) else {
        return Ok(None);
    };
    let packet = batch.seal_retry(prefix, range, (flight, numbers, path), now, output)?;
    Ok(Some(PendingLongTlsProbe { packet, recovery }))
}

fn bitmap_range(start: usize, end: usize) -> core::ops::RangeInclusive<usize> {
    start / 8..=(end - 1) / 8
}

fn ack_masks(start: usize, end: usize) -> impl Iterator<Item = u8> {
    let last = end - 1;
    bitmap_range(start, end).map(move |byte| {
        let mut mask = u8::MAX;
        if byte == start / 8 {
            mask <<= start % 8;
        }
        if byte == last / 8 {
            mask &= u8::MAX >> (7 - last % 8);
        }
        mask
    })
}

/// A protected draft that advances the first-transmission cursor on commit.
#[must_use = "commit only after UDP accepts the whole datagram"]
pub struct PendingLongTlsSend<'packet, 'state> {
    packet: RecoverableCryptoLong<'packet, 'state>,
    sent: &'state mut usize,
}

impl PendingLongTlsSend<'_, '_> {
    /// Bytes to submit as one atomic UDP send.
    pub const fn as_bytes(&self) -> &[u8] {
        self.packet.as_bytes()
    }

    /// Record the sent range and advance the batch only after UDP acceptance.
    pub fn commit(self) -> SentCryptoLong {
        let receipt = self.packet.commit();
        *self.sent += receipt.len;
        receipt
    }
}

/// A probe whose packet, path allowance and backoff commit together.
#[must_use = "commit only after UDP accepts the whole probe datagram"]
pub struct PendingLongTlsProbe<'packet, 'state> {
    packet: RecoverableCryptoLong<'packet, 'state>,
    recovery: &'state mut PathRecovery,
}

impl PendingLongTlsProbe<'_, '_> {
    /// Bytes to submit as one atomic UDP send.
    pub const fn as_bytes(&self) -> &[u8] {
        self.packet.as_bytes()
    }

    /// The socket accepted this one-datagram round. Commit send and backoff.
    pub fn commit(self) -> SentCryptoLong {
        let receipt = self.packet.commit();
        self.recovery.probe_sent();
        receipt
    }
}

/// Why pending TLS did not return a usable long-packet flight.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingLongTlsOutputError {
    /// A previous TLS or CRYPTO failure requires retirement.
    Failed,
    /// The TLS provider exceeded the caller's permitted retained byte budget.
    RetentionBudget,
    /// The absolute output interval exceeds QUIC's 62-bit byte limit.
    Offset,
    /// The TLS provider skipped or re-entered an encryption level.
    KeySequence,
}

impl fmt::Display for PendingLongTlsOutputError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Failed => "pending Initial TLS must be retired",
            Self::RetentionBudget => "pending TLS output exceeds retained byte budget",
            Self::Offset => "pending TLS output exceeds the QUIC CRYPTO offset limit",
            Self::KeySequence => "unexpected pending TLS output key transition",
        })
    }
}

impl std::error::Error for PendingLongTlsOutputError {}

pub(super) struct LongTlsDrain {
    space: PacketNumberSpace,
    next_offset: VarInt,
}

impl LongTlsDrain {
    pub(super) const fn new() -> Self {
        Self {
            space: PacketNumberSpace::Initial,
            next_offset: VarInt::ZERO,
        }
    }

    pub(super) fn take(
        &mut self,
        budget: usize,
        write_hs: impl FnOnce(&mut Vec<u8>) -> Option<KeyChange>,
    ) -> Result<Option<PendingLongTlsOutput>, PendingLongTlsOutputError> {
        let space = self.space;
        if space == PacketNumberSpace::ApplicationData {
            return Ok(None);
        }
        let offset = self.next_offset;
        let mut bytes = Vec::new();
        let key_change = write_hs(&mut bytes);
        if bytes.len() > budget {
            return Err(PendingLongTlsOutputError::RetentionBudget);
        }
        let len = u64::try_from(bytes.len()).map_err(|_| PendingLongTlsOutputError::Offset)?;
        let end = offset
            .get()
            .checked_add(len)
            .and_then(VarInt::new)
            .ok_or(PendingLongTlsOutputError::Offset)?;
        let next = match (&key_change, space) {
            (None, _) => space,
            (Some(KeyChange::Handshake { .. }), PacketNumberSpace::Initial) => {
                PacketNumberSpace::Handshake
            }
            (Some(KeyChange::OneRtt { .. }), PacketNumberSpace::Handshake) => {
                PacketNumberSpace::ApplicationData
            }
            _ => return Err(PendingLongTlsOutputError::KeySequence),
        };
        if bytes.is_empty() && key_change.is_none() {
            return Ok(None);
        }
        self.space = next;
        self.next_offset = if next == space { end } else { VarInt::ZERO };
        Ok(Some(PendingLongTlsOutput {
            space,
            offset,
            bytes,
            sent: 0,
            acked: 0,
            ack_bitmap: Box::default(),
            key_change,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use quic_lattice_model::PacketNumber;

    struct TestSealer;
    impl LongPacketSealing for TestSealer {
        type Error = std::io::Error;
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
            tag: &mut [u8],
        ) -> std::io::Result<()> {
            tag.fill(0x10);
            Ok(())
        }
        fn protect_header(&self, _: &[u8], _: &mut u8, _: &mut [u8]) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn probe_skips_an_original_packet_when_its_retry_already_confirmed_all_its_bytes() {
        use quic_lattice_model::{AckRange, RttEstimator};
        use quic_lattice_wire::V1PacketKind;

        let space = PacketNumberSpace::Initial;
        let mut drain = LongTlsDrain::new();
        let limit = NonZeroUsize::new(11).unwrap();
        let mut queue = PendingLongTlsQueue::new(NonZeroUsize::MIN, limit);
        queue
            .stage(|budget| {
                drain.take(budget, |out| {
                    out.extend_from_slice(b"hello world");
                    None
                })
            })
            .unwrap();
        let mut flight = CryptoSendFlight::initial(4, 0);
        let mut numbers = PacketNumbers::new();
        let mut path = PathAmplification::unvalidated();
        path.validate_address();
        let mut output = [0; 1200];
        let prefix =
            V1LongPrefix::new(V1PacketKind::Initial, b"initial0", b"sender00", &[]).unwrap();
        let header = (&prefix, PacketNumberWidth::Two);
        let mut first_sends = [5, 6]
            .map(|count| {
                queue
                    .next_batch(space)
                    .unwrap()
                    .seal_next(
                        header,
                        NonZeroUsize::new(count).unwrap(),
                        (&mut flight, &mut numbers, &mut path),
                        Duration::ZERO,
                        (&mut output, &TestSealer),
                    )
                    .unwrap()
                    .unwrap()
                    .commit()
            })
            .into_iter();
        let first = first_sends.next().unwrap();
        let second = first_sends.next().unwrap();
        let duplicate = queue
            .retry_batch(space, first)
            .unwrap()
            .seal_retry(
                header,
                first,
                (&mut flight, &mut numbers, &mut path),
                Duration::ZERO,
                (&mut output, &TestSealer),
            )
            .unwrap()
            .commit();
        assert_ne!(first.number, duplicate.number);

        flight
            .apply_ack(
                [AckRange {
                    smallest: duplicate.number.get(),
                    largest: duplicate.number.get(),
                }]
                .into_iter(),
                |confirmed| assert!(queue.record_ack(space, confirmed)),
            )
            .unwrap();
        assert!(queue.retry_batch(space, first).is_none());
        let next_batch = queue.retry_batch(space, second).unwrap();

        let tick = Duration::from_millis(8);
        let timers = RecoveryTimers {
            initial: flight.space_timers(None),
            ..RecoveryTimers::default()
        };
        let mut recovery = PathRecovery::new(RttEstimator::new(tick), tick);
        let phase = ProbePhase::Handshake;
        let due = recovery
            .next_deadline(timers, Duration::ZERO, phase)
            .unwrap();
        // Both originals are still outstanding in the packet journal.
        assert_eq!(flight.due_probe_range(due, due.at, |_| true), Some(first));
        let probe = next_batch
            .seal_due_probe(
                header,
                (&mut flight, &mut numbers, &mut path),
                (&mut recovery, timers, phase, due.at),
                (&mut output, &TestSealer),
            )
            .unwrap()
            .unwrap()
            .commit();
        assert_eq!((probe.offset, probe.len), (second.offset, second.len));
        assert!(probe.number.get() > duplicate.number.get());
    }

    #[test]
    fn queue_seals_due_probe_from_submitted_batch_without_touching_unsent_output() {
        use quic_lattice_model::{AckRange, RttEstimator};
        use quic_lattice_wire::V1PacketKind;

        let space = PacketNumberSpace::Initial;
        let mut drain = LongTlsDrain::new();
        let limit = NonZeroUsize::new(11).unwrap();
        let mut queue = PendingLongTlsQueue::new(NonZeroUsize::new(3).unwrap(), limit);
        for payload in [b"hello".as_slice(), b" world", b"tail"] {
            queue
                .stage(|budget| {
                    drain.take(budget, |out| {
                        out.extend_from_slice(payload);
                        None
                    })
                })
                .unwrap();
        }
        let mut flight = CryptoSendFlight::initial(4, 0);
        let mut numbers = PacketNumbers::new();
        let mut path = PathAmplification::unvalidated();
        path.validate_address();
        let mut output = [0; 1200];
        let prefix =
            V1LongPrefix::new(V1PacketKind::Initial, b"initial0", b"sender00", &[]).unwrap();
        let header = (&prefix, PacketNumberWidth::Two);
        let mut first_sends = [5, 6]
            .map(|count| {
                queue
                    .next_batch(space)
                    .unwrap()
                    .seal_next(
                        header,
                        NonZeroUsize::new(count).unwrap(),
                        (&mut flight, &mut numbers, &mut path),
                        Duration::ZERO,
                        (&mut output, &TestSealer),
                    )
                    .unwrap()
                    .unwrap()
                    .commit()
            })
            .into_iter();
        let first = first_sends.next().unwrap();
        let second = first_sends.next().unwrap();
        let duplicate = queue
            .retry_batch(space, first)
            .unwrap()
            .seal_retry(
                header,
                first,
                (&mut flight, &mut numbers, &mut path),
                Duration::ZERO,
                (&mut output, &TestSealer),
            )
            .unwrap()
            .commit();
        assert_ne!(first.number, duplicate.number);

        flight
            .apply_ack(
                [AckRange {
                    smallest: duplicate.number.get(),
                    largest: duplicate.number.get(),
                }]
                .into_iter(),
                |confirmed| assert!(queue.record_ack(space, confirmed)),
            )
            .unwrap();
        assert!(queue.retry_batch(space, first).is_none());
        assert_eq!(queue.next_batch(space).unwrap().as_bytes(), b"tail");

        let tick = Duration::from_millis(8);
        let timers = RecoveryTimers {
            initial: flight.space_timers(None),
            ..RecoveryTimers::default()
        };
        let mut recovery = PathRecovery::new(RttEstimator::new(tick), tick);
        let phase = ProbePhase::Handshake;
        let due = recovery
            .next_deadline(timers, Duration::ZERO, phase)
            .unwrap();
        // Both originals are still outstanding in the packet journal.
        assert_eq!(flight.due_probe_range(due, due.at, |_| true), Some(first));
        let probe = queue
            .seal_due_probe(
                header,
                (&mut flight, &mut numbers, &mut path),
                (&mut recovery, timers, phase, due.at),
                (&mut output, &TestSealer),
            )
            .unwrap()
            .unwrap()
            .commit();
        assert_eq!((probe.offset, probe.len), (second.offset, second.len));
        assert!(probe.number.get() > duplicate.number.get());
        assert_eq!(queue.next_batch(space).unwrap().unsent_len(), 4);
        assert!(
            queue
                .seal_due_probe(
                    header,
                    (&mut flight, &mut numbers, &mut path),
                    (&mut recovery, timers, phase, due.at),
                    (&mut output, &TestSealer)
                )
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn retiring_initial_flight_drops_only_that_space_after_key_transfer() {
        use quic_lattice_model::{RttEstimator, SpaceTimers};
        use tls_lattice::rustls::{
            crypto,
            quic::{Side, v1_initial_keys},
        };

        #[cfg(feature = "tls-rustls-ring")]
        #[allow(deprecated)]
        let provider = crypto::ring::default_provider();
        #[cfg(all(not(feature = "tls-rustls-ring"), feature = "tls-rustls-aws-lc"))]
        let provider = crypto::aws_lc_rs::default_provider();
        let keys = v1_initial_keys(&provider, b"initial0", Side::Server).unwrap();
        let mut drain = LongTlsDrain::new();
        let limit = NonZeroUsize::new(32).unwrap();
        let mut queue = PendingLongTlsQueue::new(NonZeroUsize::new(2).unwrap(), limit);
        for (text, key_change) in [
            (b"initial".as_slice(), Some(KeyChange::Handshake { keys })),
            (b"handshake".as_slice(), None),
        ] {
            assert_eq!(
                queue
                    .stage(|budget| drain.take(budget, |out| {
                        out.extend_from_slice(text);
                        key_change
                    }))
                    .unwrap(),
                LongTlsQueueProgress::Queued
            );
        }
        let mut initial = Some(CryptoSendFlight::initial(2, 0));
        let mut handshake = Some(CryptoSendFlight::handshake(2, 0));
        let mut path = PathAmplification::unvalidated();
        path.receive_attributed(1200);
        let mut output = [0; 1200];
        let [first, other] = [
            (
                PacketNumberSpace::Initial,
                V1PacketKind::Initial,
                &mut initial,
            ),
            (
                PacketNumberSpace::Handshake,
                V1PacketKind::Handshake,
                &mut handshake,
            ),
        ]
        .map(|(space, kind, flight)| {
            let prefix = V1LongPrefix::new(kind, b"initial0", b"sender00", &[]).unwrap();
            queue
                .next_batch(space)
                .unwrap()
                .seal_next(
                    (&prefix, PacketNumberWidth::Two),
                    limit,
                    (
                        flight.as_mut().unwrap(),
                        &mut PacketNumbers::new(),
                        &mut path,
                    ),
                    Duration::ZERO,
                    (&mut output, &TestSealer),
                )
                .unwrap()
                .unwrap()
                .commit()
        });
        let unit = Duration::from_millis(8);
        let mut recovery = PathRecovery::new(RttEstimator::new(unit), unit);
        recovery.probe_sent();
        let mut timers = RecoveryTimers {
            initial: initial.as_ref().unwrap().space_timers(Some(unit)),
            handshake: handshake.as_ref().unwrap().space_timers(None),
            application_data: SpaceTimers {
                last_ack_eliciting_send: Some(unit),
                ..SpaceTimers::default()
            },
        };
        let original = timers;
        assert!(!queue.retire_long_flight(&mut initial, &mut timers, &mut recovery));
        assert!(initial.is_some());
        assert_eq!(timers, original);
        assert!(
            queue
                .retry_batch(PacketNumberSpace::Initial, first)
                .is_some()
        );
        assert_eq!(
            queue.stage(|_| panic!("blocked by old flight")).unwrap(),
            LongTlsQueueProgress::Backpressured
        );

        assert!(matches!(
            queue
                .next_batch(PacketNumberSpace::Initial)
                .unwrap()
                .take_key_change(),
            Some(KeyChange::Handshake { .. })
        ));
        assert!(queue.retire_long_flight(&mut initial, &mut timers, &mut recovery));
        assert!(initial.is_none());
        assert!(
            queue
                .retry_batch(PacketNumberSpace::Initial, first)
                .is_none()
        );
        assert!(!queue.record_ack(PacketNumberSpace::Initial, first));
        assert!(
            queue
                .retry_batch(PacketNumberSpace::Handshake, other)
                .is_some()
        );
        assert_eq!(timers.initial, SpaceTimers::default());
        assert_eq!(timers.handshake, original.handshake);
        assert_eq!(timers.application_data, original.application_data);
        let next = recovery
            .next_deadline(timers, Duration::ZERO, ProbePhase::Handshake)
            .unwrap();
        assert_eq!(
            (next.space, next.at),
            (PacketNumberSpace::Handshake, unit * 3)
        );
        recovery.probe_sent();
        assert!(!queue.retire_long_flight(&mut initial, &mut timers, &mut recovery));
        assert_eq!(
            recovery
                .next_deadline(timers, Duration::ZERO, ProbePhase::Handshake)
                .unwrap()
                .at,
            unit * 6
        );

        assert_eq!(
            queue
                .stage(|budget| drain.take(budget, |out| {
                    out.extend_from_slice(b"next");
                    None
                }))
                .unwrap(),
            LongTlsQueueProgress::Queued
        );
        assert_eq!(
            queue
                .next_batch(PacketNumberSpace::Handshake)
                .unwrap()
                .offset()
                .get(),
            9
        );
        assert!(queue.record_ack(PacketNumberSpace::Handshake, other));
        assert!(queue.retire_long_flight(&mut handshake, &mut timers, &mut recovery));
        assert!(handshake.is_none());
        assert_eq!(timers.handshake, SpaceTimers::default());
        assert_eq!(timers.application_data, original.application_data);
        assert!(queue.next_batch(PacketNumberSpace::Handshake).is_none());
    }

    #[test]
    fn bounded_queue_holds_submitted_bytes_until_ack_and_reuses_the_slot() {
        let mut drain = LongTlsDrain::new();
        let mut queue = PendingLongTlsQueue::new(NonZeroUsize::MIN, NonZeroUsize::new(2).unwrap());
        let initial = PacketNumberSpace::Initial;
        assert_eq!(
            queue
                .stage(|budget| drain.take(budget, |out| {
                    out.extend_from_slice(b"ab");
                    None
                }))
                .unwrap(),
            LongTlsQueueProgress::Queued
        );

        queue.next_batch(initial).unwrap().sent = 2;
        assert!(queue.next_batch(initial).is_none());
        assert_eq!(
            queue
                .stage(|_| panic!("full queue must not poll TLS"))
                .unwrap(),
            LongTlsQueueProgress::Backpressured
        );
        let receipt = SentCryptoLong {
            number: quic_lattice_model::PacketNumber::new(0).unwrap(),
            offset: VarInt::ZERO,
            len: 2,
        };
        assert_eq!(
            queue.retry_batch(initial, receipt).unwrap().as_bytes(),
            b"ab"
        );
        assert!(!queue.record_ack(PacketNumberSpace::Handshake, receipt));
        assert!(queue.record_ack(initial, receipt));
        assert!(queue.retry_batch(initial, receipt).is_none());
        assert_eq!(
            queue.stage(|budget| drain.take(budget, |_| None)).unwrap(),
            LongTlsQueueProgress::Idle
        );
        assert_eq!(
            queue
                .stage(|budget| drain.take(budget, |out| {
                    out.extend_from_slice(b"cd");
                    None
                }))
                .unwrap(),
            LongTlsQueueProgress::Queued
        );
        assert_eq!(queue.next_batch(initial).unwrap().offset().get(), 2);
    }

    #[test]
    fn later_batch_can_send_and_retire_while_earlier_bytes_still_need_retry() {
        let mut drain = LongTlsDrain::new();
        let limit = NonZeroUsize::new(2).unwrap();
        let mut queue = PendingLongTlsQueue::new(limit, limit);
        for bytes in [b"ab", b"cd"] {
            assert_eq!(
                queue
                    .stage(|budget| drain.take(budget, |out| {
                        out.extend_from_slice(bytes);
                        None
                    }))
                    .unwrap(),
                LongTlsQueueProgress::Queued
            );
        }
        let space = PacketNumberSpace::Initial;
        for offset in [0, 2] {
            let next = queue.next_batch(space).unwrap();
            assert_eq!(next.offset().get(), offset);
            next.sent = 2;
        }
        let receipt = |offset, len| SentCryptoLong {
            number: quic_lattice_model::PacketNumber::new(offset).unwrap(),
            offset: VarInt::new(offset).unwrap(),
            len,
        };
        assert!(!queue.record_ack(space, receipt(1, 2)));
        assert!(queue.retry_batch(space, receipt(1, 2)).is_none());
        assert!(queue.record_ack(space, receipt(2, 2)));
        assert!(queue.retry_batch(space, receipt(2, 2)).is_none());
        assert_eq!(
            queue.retry_batch(space, receipt(0, 2)).unwrap().as_bytes(),
            b"ab"
        );
        assert_eq!(
            queue
                .stage(|budget| drain.take(budget, |out| {
                    out.extend_from_slice(b"ef");
                    None
                }))
                .unwrap(),
            LongTlsQueueProgress::Queued
        );
        assert_eq!(queue.next_batch(space).unwrap().offset().get(), 4);
    }

    #[test]
    fn idle_drain_does_not_move_offset_or_report_output() {
        let mut drain = LongTlsDrain::new();
        assert!(drain.take(0, |_| None).unwrap().is_none());
        for (start, bytes) in [(0, b"ab".as_slice()), (2, b"cde".as_slice())] {
            let output = drain
                .take(3, |out| {
                    out.extend_from_slice(bytes);
                    None
                })
                .unwrap()
                .unwrap();
            assert_eq!(output.offset().get(), start);
            assert_eq!(output.space(), PacketNumberSpace::Initial);
            assert_eq!(
                output.retained().range(output.offset(), bytes.len()),
                Some(bytes)
            );
        }
    }

    #[test]
    fn only_distinct_acknowledged_bytes_retire_a_sent_batch() {
        let mut drain = LongTlsDrain::new();
        drain
            .take(3, |out| {
                out.extend_from_slice(b"old");
                None
            })
            .unwrap();
        let mut batch = drain
            .take(20, |out| {
                out.extend_from_slice(b"0123456789abcdefghij");
                None
            })
            .unwrap()
            .unwrap();
        let receipt = |offset, len| SentCryptoLong {
            number: quic_lattice_model::PacketNumber::new(0).unwrap(),
            offset: VarInt::new(offset).unwrap(),
            len,
        };
        let initial = PacketNumberSpace::Initial;
        batch.sent = 13;
        assert!(!batch.is_reclaimable());
        assert!(!batch.record_ack(initial, receipt(14, 3))); // crosses the sent boundary
        assert!(!batch.record_ack(initial, receipt(2, 2))); // previous batch
        assert!(!batch.record_ack(initial, receipt(3, 0)));
        assert!(!batch.record_ack(initial, receipt(4, usize::MAX)));
        assert!(!batch.record_ack(PacketNumberSpace::Handshake, receipt(3, 13)));
        assert!(batch.record_ack(initial, receipt(9, 7))); // tail first, crosses bitmap byte
        assert!(batch.record_ack(initial, receipt(9, 7))); // retransmission overlap
        assert!(batch.record_ack(initial, receipt(7, 7))); // partial overlap
        assert!(!batch.is_reclaimable());
        batch.sent = batch.bytes.len();
        assert!(batch.record_ack(initial, receipt(14, 9)));
        assert!(!batch.is_reclaimable());
        assert!(batch.record_ack(initial, receipt(3, 4)));
        assert!(batch.is_reclaimable());
        assert!(batch.record_ack(initial, receipt(3, 20)));
        assert!(batch.is_reclaimable());
    }

    #[test]
    fn rejects_the_whole_over_budget_batch_and_offset_overflow() {
        let mut drain = LongTlsDrain::new();
        assert!(matches!(
            drain.take(2, |out| {
                out.extend(b"abc");
                None
            }),
            Err(PendingLongTlsOutputError::RetentionBudget)
        ));
        assert_eq!(drain.next_offset, VarInt::ZERO);

        drain.next_offset = VarInt::new(VarInt::MAX - 1).unwrap();
        assert!(matches!(
            drain.take(2, |out| {
                out.extend(b"ab");
                None
            }),
            Err(PendingLongTlsOutputError::Offset)
        ));
        assert_eq!(drain.next_offset.get(), VarInt::MAX - 1);
    }
}

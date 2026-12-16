use core::{fmt, num::NonZeroUsize, time::Duration};

use quic_lattice_model::{
    PacketNumberSpace, PacketNumberWidth, PacketNumbers, PathAmplification, PathRecovery,
    ProbePhase, RecoveryTimers, RetainedCrypto, VarInt,
};
use quic_lattice_wire::V1LongPrefix;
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
/// Keep one queue per route generation; dispatch timers, UDP sends and flight
/// history remain the driver's responsibility. Drop the queue on retirement.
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

    /// Select retained bytes for a loss receipt from this route and flight.
    pub fn retry_batch(
        &self,
        space: PacketNumberSpace,
        lost: SentCryptoLong,
    ) -> Option<&PendingLongTlsOutput> {
        self.batches.iter().find(|batch| {
            batch.space == space
                && !batch.is_reclaimable()
                && batch.submitted().range(lost.offset, lost.len).is_some()
        })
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
        if space != self.space || receipt.len == 0 {
            return false;
        }
        let Some(start) = receipt
            .offset
            .get()
            .checked_sub(self.offset.get())
            .and_then(|offset| usize::try_from(offset).ok())
        else {
            return false;
        };
        let Some(end) = start
            .checked_add(receipt.len)
            .filter(|end| *end <= self.sent)
        else {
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
        let last = end - 1;
        let first_byte = start / 8;
        let last_byte = last / 8;
        for (index, bits) in self.ack_bitmap[first_byte..=last_byte]
            .iter_mut()
            .enumerate()
        {
            let mut mask = u8::MAX;
            if index == 0 {
                mask <<= start % 8;
            }
            if first_byte + index == last_byte {
                mask &= u8::MAX >> (7 - last % 8);
            }
            self.acked += (mask & !*bits).count_ones() as usize;
            *bits |= mask;
        }
        if self.acked == self.bytes.len() {
            self.ack_bitmap = Box::default();
        }
        true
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
    ) -> Result<Option<PendingLongTlsProbe<'packet, 'state>>, TrackedCryptoLongError<P::Error>>
    {
        let own_timers = match self.space {
            PacketNumberSpace::Initial => &mut timers.initial,
            PacketNumberSpace::Handshake => &mut timers.handshake,
            PacketNumberSpace::ApplicationData => return Ok(None),
        };
        *own_timers = flight.space_timers(own_timers.loss_at);
        let Some(deadline) = recovery.next_deadline(timers, now, phase) else {
            return Ok(None);
        };
        if deadline.space != self.space || self.acked == self.bytes.len() {
            return Ok(None);
        }
        let submitted = self.submitted();
        let Some(range) = flight.due_probe_range(deadline, now, |range| {
            submitted.range(range.offset, range.len).is_some()
        }) else {
            return Ok(None);
        };
        let packet = self.seal_retry(prefix, range, (flight, numbers, path), now, output)?;
        Ok(Some(PendingLongTlsProbe { packet, recovery }))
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

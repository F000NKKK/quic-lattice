use core::{fmt, num::NonZeroUsize, time::Duration};

use quic_lattice_model::{
    PacketNumberSpace, PacketNumberWidth, PacketNumbers, PathAmplification, RetainedCrypto, VarInt,
};
use quic_lattice_wire::V1LongPrefix;
use tls_lattice::rustls::quic::KeyChange;

use crate::packet::{
    CryptoSendFlight, LongPacketSealing, RecoverableCryptoLong, SentCryptoLong,
    TrackedCryptoLongError,
};

/// Outbound bytes drained from one TLS level, before a possible key change.
/// The socket owner can keep this allocation for loss recovery without
/// borrowing the TLS connection or copying its plaintext into another buffer.
pub struct PendingLongTlsOutput {
    space: PacketNumberSpace,
    offset: VarInt,
    bytes: Vec<u8>,
    sent: usize,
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
        let submitted = RetainedCrypto::new(self.space, self.offset, &self.bytes[..self.sent])
            .expect("checked while draining TLS output");
        flight.seal_retained(
            prefix,
            width,
            (&submitted, lost.offset, lost.len),
            (numbers, path),
            sent_at,
            output,
        )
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
            key_change,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

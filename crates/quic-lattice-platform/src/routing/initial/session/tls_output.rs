use core::fmt;

use quic_lattice_model::{PacketNumberSpace, RetainedCrypto, VarInt};
use tls_lattice::rustls::quic::KeyChange;

/// Outbound bytes drained from one TLS level, before a possible key change.
/// The socket owner can keep this allocation for loss recovery without
/// borrowing the TLS connection or copying its plaintext into another buffer.
pub struct PendingLongTlsOutput {
    space: PacketNumberSpace,
    offset: VarInt,
    bytes: Vec<u8>,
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

    /// Take the keys for future output without changing this batch's level.
    /// 1-RTT keys alone are not proof that the peer has finished handshaking.
    pub fn take_key_change(&mut self) -> Option<KeyChange> {
        self.key_change.take()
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

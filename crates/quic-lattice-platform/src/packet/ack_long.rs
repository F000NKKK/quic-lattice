use core::{fmt, time::Duration};

use quic_lattice_model::{
    PacketNumberWidth, PacketNumbers, PathAmplification, PathDatagramReservation, RecordSendError,
    SentPacket, SentPacketReservation, SentPackets,
};
use quic_lattice_wire::{AckEncodeError, AckFrameEncoder, V1LongPrefix, V1PacketKind};

use super::seal::{LongPacketSealing, SealLongPacketError, protect_in_place, protected_size};

/// Failure preparing a standalone Handshake ACK-only datagram.
#[derive(Debug)]
pub enum HandshakeAckError<E> {
    /// Initial has separate datagram padding requirements; 0-RTT forbids ACK.
    WrongSpace,
    /// The prepared ACK could not be written.
    Frame(AckEncodeError),
    /// The full outgoing UDP payload exceeds this path's allowance.
    AmplificationLimited,
    /// Send-history admission refused the packet number or timestamp.
    Journal(RecordSendError),
    /// The Handshake packet number allocator is exhausted.
    NumberExhausted,
    /// Packet size preflight or protection failed.
    Seal(SealLongPacketError<E>),
}

impl<E: fmt::Display> fmt::Display for HandshakeAckError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSpace => out.write_str("QUIC ACK-only packet requires Handshake space"),
            Self::Frame(error) => fmt::Display::fmt(error, out),
            Self::AmplificationLimited => out.write_str("QUIC path amplification limit"),
            Self::Journal(error) => {
                write!(out, "QUIC send journal refused ACK admission: {error:?}")
            }
            Self::NumberExhausted => out.write_str("QUIC Handshake packet numbers exhausted"),
            Self::Seal(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for HandshakeAckError<E> {}

/// Protected Handshake ACK with the full UDP allowance and journal held.
#[must_use = "commit after UDP accepts the whole datagram, or drop when definitely unsent"]
pub struct TrackedHandshakeAck<'packet, 'state> {
    bytes: &'packet [u8],
    path: PathDatagramReservation<'state>,
    journal: SentPacketReservation<'state>,
}

impl TrackedHandshakeAck<'_, '_> {
    /// Exact datagram bytes.
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes
    }

    /// Records a fully accepted UDP send without an in-flight packet or PTO.
    /// Drop only if definitely unsent; its packet number remains consumed.
    pub fn commit(self) {
        self.path.commit();
        self.journal.commit();
    }
}

/// Encode one Handshake ACK directly into caller-owned UDP storage.
///
/// Does not add PADDING: ACK-only packets must not count in flight. If the
/// protection sample cannot fit without padding, refuse the packet. Use the
/// same allocator and journal as all other Handshake sends, and the same
/// recovery epoch for `sent_at`. Authenticated receipt is a separate step.
pub fn seal_handshake_ack_v1_long<'packet, 'state, P: LongPacketSealing>(
    prefix: &V1LongPrefix<'_>,
    width: PacketNumberWidth,
    ack: &AckFrameEncoder<'_>,
    (numbers, journal, path): (
        &mut PacketNumbers,
        &'state mut SentPackets,
        &'state mut PathAmplification,
    ),
    sent_at: Duration,
    output: &'packet mut [u8],
    protection: &P,
) -> Result<TrackedHandshakeAck<'packet, 'state>, HandshakeAckError<P::Error>> {
    if prefix.kind() != V1PacketKind::Handshake {
        return Err(HandshakeAckError::WrongSpace);
    }
    let payload_len = ack.encoded_len();
    let protected =
        protected_size(width, payload_len, protection).map_err(HandshakeAckError::Seal)?;
    let offset = prefix
        .encoded_len(width, protected)
        .map_err(|error| HandshakeAckError::Seal(SealLongPacketError::Prefix(error)))?;
    let length = offset
        .checked_add(protected)
        .ok_or(HandshakeAckError::Seal(SealLongPacketError::ShortOutput))?;
    let output = output
        .get_mut(..length)
        .ok_or(HandshakeAckError::Seal(SealLongPacketError::ShortOutput))?;
    let number = numbers.peek().ok_or(HandshakeAckError::NumberExhausted)?;
    let path = path
        .reserve(length as u64)
        .ok_or(HandshakeAckError::AmplificationLimited)?;
    let journal = journal
        .reserve_ack_only_send(SentPacket { number, sent_at })
        .map_err(HandshakeAckError::Journal)?;
    let body = prefix
        .write(width, protected, output)
        .map_err(|error| HandshakeAckError::Seal(SealLongPacketError::Prefix(error)))?;
    ack.write(&mut body[width.bytes()..width.bytes() + payload_len])
        .map_err(HandshakeAckError::Frame)?;
    let used = numbers.take_next();
    debug_assert_eq!(used, Some(number));
    protect_in_place(output, offset, number, width, payload_len, protection)
        .map_err(HandshakeAckError::Seal)?;
    Ok(TrackedHandshakeAck {
        bytes: output,
        path,
        journal,
    })
}

#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use quic_lattice_model::{AckRange, ApplyAckError, PacketNumber, VarInt};
    use std::io;

    use super::*;

    struct Probe {
        calls: Cell<usize>,
        sample: usize,
        fail: bool,
    }

    impl LongPacketSealing for Probe {
        type Error = io::Error;
        fn sample_len(&self) -> usize {
            self.sample
        }
        fn tag_len(&self) -> usize {
            16
        }
        fn seal_payload(
            &self,
            _: PacketNumber,
            _: &[u8],
            data: &mut [u8],
            _: &mut [u8],
        ) -> io::Result<()> {
            assert_eq!(data, [2, 1, 0, 0, 0]);
            self.calls.set(self.calls.get() + 1);
            if self.fail {
                Err(io::Error::other("test"))
            } else {
                Ok(())
            }
        }
        fn protect_header(&self, _: &[u8], _: &mut u8, _: &mut [u8]) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn short_sample_and_unpaid_path_do_not_touch_output_or_numbers() {
        let prefix = V1LongPrefix::new(V1PacketKind::Handshake, b"server", b"client", &[]).unwrap();
        let initial = V1LongPrefix::new(V1PacketKind::Initial, b"server", b"client", &[]).unwrap();
        let ack = AckFrameEncoder::new(
            &[AckRange {
                smallest: 1,
                largest: 1,
            }],
            VarInt::ZERO,
            None,
        )
        .unwrap();
        let mut numbers = PacketNumbers::new();
        let mut journal = SentPackets::with_exact_history(0, 1);
        let mut path = PathAmplification::unvalidated();
        let mut bytes = [0x5a; 100];
        let width = PacketNumberWidth::One;
        let probe = Probe {
            calls: Cell::new(0),
            sample: 16,
            fail: false,
        };
        let large = Probe {
            calls: Cell::new(0),
            sample: 20,
            fail: false,
        };
        assert!(matches!(
            seal_handshake_ack_v1_long(
                &prefix,
                width,
                &ack,
                (&mut numbers, &mut journal, &mut path),
                Duration::ZERO,
                &mut bytes,
                &probe
            ),
            Err(HandshakeAckError::AmplificationLimited)
        ));
        assert!(matches!(
            seal_handshake_ack_v1_long(
                &initial,
                width,
                &ack,
                (&mut numbers, &mut journal, &mut path),
                Duration::ZERO,
                &mut bytes,
                &probe
            ),
            Err(HandshakeAckError::WrongSpace)
        ));
        assert!(matches!(
            seal_handshake_ack_v1_long(
                &prefix,
                width,
                &ack,
                (&mut numbers, &mut journal, &mut path),
                Duration::ZERO,
                &mut bytes,
                &large
            ),
            Err(HandshakeAckError::Seal(SealLongPacketError::ShortSample))
        ));
        assert_eq!(bytes, [0x5a; 100]);
        assert_eq!(numbers.peek().unwrap().get(), 0);
        assert_eq!(probe.calls.get() + large.calls.get(), 0);
    }

    #[test]
    fn discarded_and_failed_drafts_do_not_spend_path_or_enter_exact_history() {
        let prefix = V1LongPrefix::new(V1PacketKind::Handshake, b"server", b"client", &[]).unwrap();
        let ack = AckFrameEncoder::new(
            &[AckRange {
                smallest: 1,
                largest: 1,
            }],
            VarInt::ZERO,
            None,
        )
        .unwrap();
        let mut numbers = PacketNumbers::new();
        // An ACK-only send must not require an in-flight slot.
        let mut journal = SentPackets::with_exact_history(0, 1);
        let mut path = PathAmplification::unvalidated();
        path.receive_attributed(60);
        let mut bytes = [0x5a; 100];
        let width = PacketNumberWidth::One;
        let probe = Probe {
            calls: Cell::new(0),
            sample: 16,
            fail: false,
        };
        let fail = Probe {
            calls: Cell::new(0),
            sample: 16,
            fail: true,
        };
        assert!(matches!(
            seal_handshake_ack_v1_long(
                &prefix,
                width,
                &ack,
                (&mut numbers, &mut journal, &mut path),
                Duration::ZERO,
                &mut bytes,
                &fail
            ),
            Err(HandshakeAckError::Seal(SealLongPacketError::Protection(_)))
        ));
        {
            let unsent = seal_handshake_ack_v1_long(
                &prefix,
                width,
                &ack,
                (&mut numbers, &mut journal, &mut path),
                Duration::ZERO,
                &mut bytes,
                &probe,
            )
            .unwrap();
            assert!(unsent.as_bytes().len() < 100);
        }
        assert_eq!(path.remaining(), Some(180));
        assert_eq!(numbers.peek().unwrap().get(), 2);
        let datagram = seal_handshake_ack_v1_long(
            &prefix,
            width,
            &ack,
            (&mut numbers, &mut journal, &mut path),
            Duration::ZERO,
            &mut bytes,
            &probe,
        )
        .unwrap();
        let length = datagram.as_bytes().len();
        datagram.commit();
        assert_eq!(path.remaining(), Some(180 - length as u64));
        assert_eq!(journal.outstanding().len(), 0);
        assert_eq!(journal.last_ack_eliciting_send(), None);
        assert_eq!(
            journal.apply_validated_ack(
                &[AckRange {
                    smallest: 0,
                    largest: 2
                }],
                |_| unreachable!()
            ),
            Err(ApplyAckError::AcknowledgesUnsent)
        );
        journal
            .apply_validated_ack(
                &[AckRange {
                    smallest: 2,
                    largest: 2,
                }],
                |_| unreachable!(),
            )
            .unwrap();
        assert!(bytes[length..].iter().all(|&b| b == 0x5a));
    }
}

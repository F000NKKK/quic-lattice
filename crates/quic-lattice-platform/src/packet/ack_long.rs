use core::{fmt, time::Duration};

use quic_lattice_model::{
    PacketNumberWidth, PacketNumbers, PathAmplification, PathDatagramReservation, RecordSendError,
    SentPacket, SentPacketReservation, SentPackets,
};
use quic_lattice_wire::{AckEncodeError, AckFrameEncoder, V1LongPrefix, V1PacketKind};

use super::seal::{LongPacketSealing, SealLongPacketError, layout_long, protect_in_place};

/// Failure preparing a standalone Initial or Handshake ACK datagram.
#[derive(Debug)]
pub enum LongAckPacketError<E> {
    /// Sender policy does not match the packet space; 0-RTT forbids ACK.
    WrongSpace,
    /// The prepared ACK could not be written.
    Frame(AckEncodeError),
    /// The full outgoing UDP payload exceeds this path's allowance.
    AmplificationLimited,
    /// Send-history admission refused the packet number or timestamp.
    Journal(RecordSendError),
    /// The selected packet number allocator is exhausted.
    NumberExhausted,
    /// Packet size preflight or protection failed.
    Seal(SealLongPacketError<E>),
}

impl<E: fmt::Display> fmt::Display for LongAckPacketError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSpace => out.write_str("QUIC ACK policy does not match the packet space"),
            Self::Frame(error) => fmt::Display::fmt(error, out),
            Self::AmplificationLimited => out.write_str("QUIC path amplification limit"),
            Self::Journal(error) => {
                write!(out, "QUIC send journal refused ACK admission: {error:?}")
            }
            Self::NumberExhausted => out.write_str("QUIC long ACK packet numbers exhausted"),
            Self::Seal(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for LongAckPacketError<E> {}

/// Protected long ACK with the full UDP allowance and journal held.
#[must_use = "commit after UDP accepts the whole datagram, or drop when definitely unsent"]
pub struct TrackedLongAck<'packet, 'state> {
    bytes: &'packet [u8],
    padded: bool,
    path: PathDatagramReservation<'state>,
    journal: SentPacketReservation<'state>,
}

impl TrackedLongAck<'_, '_> {
    /// Exact datagram bytes.
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes
    }

    /// Whether this datagram carries PADDING and therefore counts in flight.
    pub const fn counts_in_flight(&self) -> bool {
        self.padded
    }

    /// Records a fully accepted UDP send. Neither form starts PTO.
    /// Drop only if definitely unsent; its packet number remains consumed.
    pub fn commit(self) {
        self.path.commit();
        self.journal.commit();
    }
}

/// Backward-compatible name for a Handshake acknowledgment error.
pub type HandshakeAckError<E> = LongAckPacketError<E>;

/// Backward-compatible name for a tracked Handshake acknowledgment.
pub type TrackedHandshakeAck<'packet, 'state> = TrackedLongAck<'packet, 'state>;

/// Role-specific datagram policy for a standalone Initial ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitialAckSender {
    /// A client must pad an Initial datagram to the v1 minimum.
    Client,
    /// The server may send a shorter ACK-only Initial datagram.
    Server,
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
    seal_long_ack(
        prefix,
        (width, false),
        ack,
        (numbers, journal, path),
        sent_at,
        output,
        protection,
    )
}

/// Encode an Initial ACK using the selected sender's UDP padding policy.
/// The client reserves an in-flight slot only when PADDING was added; the
/// server has no minimum datagram size for a non-eliciting ACK. Neither arms PTO.
pub fn seal_initial_ack_v1_long<'packet, 'state, P: LongPacketSealing>(
    prefix: &V1LongPrefix<'_>,
    (width, sender): (PacketNumberWidth, InitialAckSender),
    ack: &AckFrameEncoder<'_>,
    state: (
        &mut PacketNumbers,
        &'state mut SentPackets,
        &'state mut PathAmplification,
    ),
    sent_at: Duration,
    output: &'packet mut [u8],
    protection: &P,
) -> Result<TrackedLongAck<'packet, 'state>, LongAckPacketError<P::Error>> {
    if prefix.kind() != V1PacketKind::Initial {
        return Err(LongAckPacketError::WrongSpace);
    }
    seal_long_ack(
        prefix,
        (width, sender == InitialAckSender::Client),
        ack,
        state,
        sent_at,
        output,
        protection,
    )
}

fn seal_long_ack<'packet, 'state, P: LongPacketSealing>(
    prefix: &V1LongPrefix<'_>,
    (width, pad_initial): (PacketNumberWidth, bool),
    ack: &AckFrameEncoder<'_>,
    (numbers, journal, path): (
        &mut PacketNumbers,
        &'state mut SentPackets,
        &'state mut PathAmplification,
    ),
    sent_at: Duration,
    output: &'packet mut [u8],
    protection: &P,
) -> Result<TrackedLongAck<'packet, 'state>, LongAckPacketError<P::Error>> {
    let frame = ack.encoded_len();
    let layout = layout_long(
        prefix,
        width,
        frame,
        output.len(),
        (pad_initial, pad_initial),
        protection,
    )
    .map_err(LongAckPacketError::Seal)?;
    let padded = layout.payload_len != frame;
    let output = &mut output[..layout.len];
    let number = numbers.peek().ok_or(LongAckPacketError::NumberExhausted)?;
    let path = path
        .reserve(layout.len as u64)
        .ok_or(LongAckPacketError::AmplificationLimited)?;
    let sent = SentPacket { number, sent_at };
    let journal = if padded {
        journal.reserve_padded_ack_send(sent)
    } else {
        journal.reserve_ack_only_send(sent)
    }
    .map_err(LongAckPacketError::Journal)?;
    let body = prefix
        .write(width, layout.protected, output)
        .map_err(|error| LongAckPacketError::Seal(SealLongPacketError::Prefix(error)))?;
    let payload = &mut body[width.bytes()..width.bytes() + layout.payload_len];
    let (frame_bytes, padding) = payload.split_at_mut(frame);
    ack.write(frame_bytes).map_err(LongAckPacketError::Frame)?;
    padding.fill(0);
    let used = numbers.take_next();
    debug_assert_eq!(used, Some(number));
    protect_in_place(
        output,
        layout.header_len,
        number,
        width,
        layout.payload_len,
        protection,
    )
    .map_err(LongAckPacketError::Seal)?;
    Ok(TrackedLongAck {
        bytes: output,
        padded,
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
            assert_eq!(&data[..5], &[2, 1, 0, 0, 0]);
            assert!(data[5..].iter().all(|&byte| byte == 0));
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
    fn client_padding_uses_one_flight_slot_without_arming_pto_but_server_ack_does_not() {
        let prefix = V1LongPrefix::new(V1PacketKind::Initial, b"server", b"client", &[]).unwrap();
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
        let mut journal = SentPackets::with_exact_history(1, 0);
        let mut path = PathAmplification::unvalidated();
        let mut bytes = [0x5a; 1220];
        let width = PacketNumberWidth::One;
        let probe = Probe {
            calls: Cell::new(0),
            sample: 16,
            fail: false,
        };
        path.receive_attributed(399);
        assert!(matches!(
            seal_initial_ack_v1_long(
                &prefix,
                (width, InitialAckSender::Client),
                &ack,
                (&mut numbers, &mut journal, &mut path),
                Duration::ZERO,
                &mut bytes,
                &probe
            ),
            Err(LongAckPacketError::AmplificationLimited)
        ));
        assert_eq!(bytes, [0x5a; 1220]);
        assert_eq!(numbers.peek().unwrap().get(), 0);
        path.receive_attributed(201);
        let client = seal_initial_ack_v1_long(
            &prefix,
            (width, InitialAckSender::Client),
            &ack,
            (&mut numbers, &mut journal, &mut path),
            Duration::ZERO,
            &mut bytes,
            &probe,
        )
        .unwrap();
        assert_eq!(client.as_bytes().len(), 1200);
        assert!(client.counts_in_flight());
        client.commit();
        assert_eq!(path.remaining(), Some(600));
        assert_eq!(journal.outstanding().len(), 1);
        assert_eq!(journal.last_ack_eliciting_send(), None);
        let previous = bytes;
        path.receive_attributed(400);
        assert!(matches!(
            seal_initial_ack_v1_long(
                &prefix,
                (width, InitialAckSender::Client),
                &ack,
                (&mut numbers, &mut journal, &mut path),
                Duration::ZERO,
                &mut bytes,
                &probe
            ),
            Err(LongAckPacketError::Journal(RecordSendError::Full))
        ));
        assert_eq!(bytes, previous);
        assert_eq!(numbers.peek().unwrap().get(), 1);
        assert_eq!(path.remaining(), Some(1800));
        let server = seal_initial_ack_v1_long(
            &prefix,
            (width, InitialAckSender::Server),
            &ack,
            (&mut numbers, &mut journal, &mut path),
            Duration::ZERO,
            &mut bytes,
            &probe,
        )
        .unwrap();
        let length = server.as_bytes().len();
        assert!(length < 1200);
        assert!(!server.counts_in_flight());
        server.commit();
        assert_eq!(path.remaining(), Some(1800 - length as u64));
        assert_eq!(journal.outstanding().len(), 1);
        let result = journal
            .apply_ack_with_evidence(
                [AckRange {
                    smallest: 0,
                    largest: 1,
                }]
                .into_iter(),
                |packet| assert_eq!(packet.number.get(), 0),
            )
            .unwrap();
        assert!(!result.newly_acked_ack_eliciting);
        assert_eq!(result.largest_newly_acked, None);
        assert_eq!(journal.outstanding().len(), 0);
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

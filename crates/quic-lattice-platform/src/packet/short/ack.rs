use core::{fmt, time::Duration};

use quic_lattice_model::{
    PacketNumber, PacketNumbers, RecordSendError, SentPacket, SentPacketReservation, SentPackets,
};
use quic_lattice_wire::{AckEncodeError, AckFrameEncoder};

use super::{
    LongPacketSealing, SealShortPacketError, ShortHeader, protected_size, seal_v1_short_in_place,
};

/// Why an ACK-only 1-RTT datagram could not be prepared.
#[derive(Debug)]
pub enum AckPacketError<E> {
    /// The prepared frame could not be written.
    Frame(AckEncodeError),
    /// Recovery bookkeeping refused admission.
    Journal(RecordSendError),
    /// No Application Data packet number remains.
    NumberExhausted,
    /// Packet size preflight or protection failed.
    Seal(SealShortPacketError<E>),
}

impl<E: fmt::Display> fmt::Display for AckPacketError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => fmt::Display::fmt(error, out),
            Self::Journal(error) => {
                write!(out, "QUIC send journal refused ACK admission: {error:?}")
            }
            Self::NumberExhausted => out.write_str("QUIC application packet numbers exhausted"),
            Self::Seal(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for AckPacketError<E> {}

/// An ACK-only datagram awaiting UDP send admission.
#[must_use = "send and commit explicitly, or drop without recording a send"]
pub struct TrackedAck<'bytes, 'journal> {
    bytes: &'bytes [u8],
    number: PacketNumber,
    reservation: SentPacketReservation<'journal>,
}

impl TrackedAck<'_, '_> {
    /// Exact datagram bytes.
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes
    }

    /// Assigned packet number, never reused after protection is attempted.
    pub const fn number(&self) -> PacketNumber {
        self.number
    }

    /// Records an accepted send, without starting an ACK-eliciting flight.
    pub fn commit(self) {
        self.reservation.commit();
    }
}

/// Seals a prepared ACK or ACK_ECN directly into the caller's datagram buffer.
///
/// No PADDING is inserted: it would make the packet count in flight. If
/// protection needs a larger sample, this ACK-only path refuses the packet
/// before consuming its number. The same allocator and journal must track
/// other Application Data packets. Use the recovery clock epoch for `sent_at`.
pub fn seal_tracked_ack_v1_short<'bytes, 'journal, P: LongPacketSealing>(
    header: &ShortHeader<'_>,
    ack: &AckFrameEncoder<'_>,
    state: (&mut PacketNumbers, &'journal mut SentPackets),
    sent_at: Duration,
    output: &'bytes mut [u8],
    protection: &P,
) -> Result<TrackedAck<'bytes, 'journal>, AckPacketError<P::Error>> {
    let (numbers, journal) = state;
    let length = ack.encoded_len();
    let protected =
        protected_size(header.width, length, protection).map_err(AckPacketError::Seal)?;
    let required = (1 + header.destination.len())
        .checked_add(protected)
        .ok_or(AckPacketError::Seal(SealShortPacketError::ShortOutput))?;
    let output = output
        .get_mut(..required)
        .ok_or(AckPacketError::Seal(SealShortPacketError::ShortOutput))?;
    let number = numbers.peek().ok_or(AckPacketError::NumberExhausted)?;
    let reservation = journal
        .reserve_ack_only_send(SentPacket { number, sent_at })
        .map_err(AckPacketError::Journal)?;
    let offset = header.payload_offset();
    ack.write(&mut output[offset..offset + length])
        .map_err(AckPacketError::Frame)?;
    let number = numbers.take_next().ok_or(AckPacketError::NumberExhausted)?;
    let len = seal_v1_short_in_place(header, number, length, output, protection)
        .map_err(AckPacketError::Seal)?;
    Ok(TrackedAck {
        bytes: &output[..len],
        number,
        reservation,
    })
}

#[cfg(test)]
mod tests {
    use std::{cell::Cell, io};

    use quic_lattice_model::{AckRange, ApplyAckError, PacketNumberWidth, VarInt};

    use super::*;

    struct Sealer {
        count: Cell<usize>,
        sample: usize,
        fail: bool,
    }

    impl LongPacketSealing for Sealer {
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
            payload: &mut [u8],
            tag: &mut [u8],
        ) -> Result<(), Self::Error> {
            self.count.set(self.count.get() + 1);
            assert_eq!(payload, [2, 1, 0, 0, 0]);
            if self.fail {
                return Err(io::Error::other("test failure"));
            }
            tag.fill(0x33);
            Ok(())
        }

        fn protect_header(&self, _: &[u8], _: &mut u8, _: &mut [u8]) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[test]
    fn preflights_without_padding_and_records_only_accepted_ack_only_packets() {
        let header = ShortHeader::new(b"dst", PacketNumberWidth::One, false, false).unwrap();
        let range = [AckRange {
            smallest: 1,
            largest: 1,
        }];
        let ack = AckFrameEncoder::new(&range, VarInt::ZERO, None).unwrap();
        let mut numbers = PacketNumbers::new();
        let mut sent = SentPackets::with_exact_history(0, 1);
        let mut out = [0xcc; 32];
        let now = Duration::ZERO;

        let insufficient = Sealer {
            count: Cell::new(0),
            sample: 20,
            fail: false,
        };
        assert!(matches!(
            seal_tracked_ack_v1_short(
                &header,
                &ack,
                (&mut numbers, &mut sent),
                now,
                &mut out,
                &insufficient
            ),
            Err(AckPacketError::Seal(SealShortPacketError::ShortSample))
        ));
        let fail = Sealer {
            count: Cell::new(0),
            sample: 16,
            fail: true,
        };
        assert!(matches!(
            seal_tracked_ack_v1_short(
                &header,
                &ack,
                (&mut numbers, &mut sent),
                now,
                &mut out[..8],
                &fail
            ),
            Err(AckPacketError::Seal(SealShortPacketError::ShortOutput))
        ));
        assert_eq!(numbers.peek().unwrap().get(), 0);
        assert_eq!(out, [0xcc; 32]);
        assert_eq!(insufficient.count.get(), 0);
        assert_eq!(fail.count.get(), 0);

        assert!(matches!(
            seal_tracked_ack_v1_short(
                &header,
                &ack,
                (&mut numbers, &mut sent),
                now,
                &mut out,
                &fail
            ),
            Err(AckPacketError::Seal(SealShortPacketError::Protection(_)))
        ));
        assert_eq!(fail.count.get(), 1);
        let pass = Sealer {
            count: Cell::new(0),
            sample: 16,
            fail: false,
        };
        let packet = seal_tracked_ack_v1_short(
            &header,
            &ack,
            (&mut numbers, &mut sent),
            now,
            &mut out,
            &pass,
        )
        .unwrap();
        assert_eq!(packet.number().get(), 1);
        assert_eq!(packet.as_bytes().len(), 26);
        packet.commit();
        assert_eq!(&out[26..], &[0xcc; 6]);
        assert_eq!(sent.outstanding().len(), 0);
        assert_eq!(sent.last_ack_eliciting_send(), None);
        assert_eq!(
            sent.apply_validated_ack(
                &[AckRange {
                    smallest: 0,
                    largest: 0
                }],
                |_| panic!()
            ),
            Err(ApplyAckError::AcknowledgesUnsent),
        );
        assert!(sent.apply_validated_ack(&range, |_| panic!()).is_ok());
    }
}

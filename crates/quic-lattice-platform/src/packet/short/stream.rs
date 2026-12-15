use core::{fmt, time::Duration};
use quic_lattice_model::{
    ConnectionSend, ConnectionSendError, PacketNumber, PacketNumbers, RecordSendError,
    SendReservation, SentPacket, SentPacketReservation, SentPackets, StreamId, VarInt,
};
use quic_lattice_wire::{StreamEncodeError, StreamFrameEncoder};

use super::{
    LongPacketSealing, SealShortPacketError, ShortHeader, protected_size, seal_v1_short_in_place,
};

/// One admitted outgoing stream direction's application bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamChunk<'a> {
    /// Connection-scoped stream ID.
    pub id: StreamId,
    /// Cumulative byte offset in this direction.
    pub offset: VarInt,
    /// Whether this chunk completes the direction.
    pub fin: bool,
    /// Borrowed application data.
    pub data: &'a [u8],
}

/// Failure constructing one authenticated STREAM datagram.
#[derive(Debug)]
pub enum StreamPacketError<E> {
    /// Stream header or offset did not fit the wire contract.
    Frame(StreamEncodeError),
    /// Stream/connection flow credit refused admission.
    Credit(ConnectionSendError),
    /// Recovery bookkeeping refused admission before sealing.
    Journal(RecordSendError),
    /// Application Data packet numbers were exhausted.
    NumberExhausted,
    /// Packet size preflight or protection failed.
    Seal(SealShortPacketError<E>),
}

impl<E: fmt::Display> fmt::Display for StreamPacketError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Frame(error) => fmt::Display::fmt(error, out),
            Self::Credit(error) => fmt::Display::fmt(error, out),
            Self::Journal(error) => write!(out, "QUIC send journal refused admission: {error:?}"),
            Self::NumberExhausted => out.write_str("QUIC application packet numbers exhausted"),
            Self::Seal(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for StreamPacketError<E> {}

/// Sealed datagram with the flow-credit reservation for its STREAM payload.
///
/// Dropping it without committing releases the reservation without spending
/// credit. Its number has already been consumed and must not be used again.
#[must_use = "send and commit explicitly, or drop to release flow credit"]
pub struct SealedStream<'bytes, 'credit> {
    bytes: &'bytes [u8],
    number: PacketNumber,
    reservation: SendReservation<'credit>,
}

impl SealedStream<'_, '_> {
    /// Exact datagram bytes; the unused caller buffer is never sent.
    pub const fn as_bytes(&self) -> &[u8] {
        self.bytes
    }

    /// Application Data packet number assigned during sealing.
    pub const fn number(&self) -> PacketNumber {
        self.number
    }

    /// Commits the accepted datagram and returns its cumulative-byte charge.
    /// Call only after atomic UDP send admission; retain the number for ACK
    /// and loss tracking. A retransmitted byte range does not charge again.
    pub fn commit(self) -> u64 {
        self.reservation.commit()
    }
}

/// A protected STREAM datagram with both send reservations held.
///
/// Commit after an accepted atomic datagram send; dropping releases both
/// reservations. The packet number remains retired in either case.
#[must_use = "send and commit explicitly, or drop to release both reservations"]
pub struct TrackedStream<'bytes, 'credit, 'journal> {
    packet: SealedStream<'bytes, 'credit>,
    flight: SentPacketReservation<'journal>,
}

impl TrackedStream<'_, '_, '_> {
    /// Application Data packet number assigned during sealing.
    pub const fn number(&self) -> PacketNumber {
        self.packet.number()
    }

    /// Exact datagram bytes.
    pub const fn as_bytes(&self) -> &[u8] {
        self.packet.as_bytes()
    }

    /// Records the accepted packet and returns its cumulative-byte charge.
    pub fn commit(self) -> u64 {
        self.flight.commit();
        self.packet.commit()
    }
}

/// Reserves recovery bookkeeping before sealing a STREAM packet.
///
/// The state tuple is (packet number allocator, flow credit, send journal)
/// for the same application number space. Use the same monotonic time epoch
/// as recovery. A full journal does not consume packet numbers or credit.
/// Commit the returned reservations together only after UDP accepts the send.
pub fn seal_tracked_stream_v1_short<'bytes, 'credit, 'journal, P: LongPacketSealing>(
    header: &ShortHeader<'_>,
    chunk: StreamChunk<'_>,
    state: (
        &mut PacketNumbers,
        &'credit mut ConnectionSend,
        &'journal mut SentPackets,
    ),
    sent_at: Duration,
    output: &'bytes mut [u8],
    protection: &P,
) -> Result<TrackedStream<'bytes, 'credit, 'journal>, StreamPacketError<P::Error>> {
    let (numbers, credit, journal) = state;
    let number = numbers.peek().ok_or(StreamPacketError::NumberExhausted)?;
    let flight = journal
        .reserve_ack_eliciting_send(SentPacket { number, sent_at })
        .map_err(StreamPacketError::Journal)?;
    let packet = seal_stream_v1_short(header, chunk, numbers, credit, output, protection)?;
    Ok(TrackedStream { packet, flight })
}

/// Preflights, lays out and seals one STREAM frame in caller-owned storage.
///
/// Only the final packet copy is made, directly in the encryption buffer.
/// Structural and credit refusals leave output and packet numbers untouched.
/// Once protection is attempted, the number is consumed even on error. Keep
/// the same allocator across key phases. Stream opening, FIN state, recovery,
/// packet-number width and congestion policy remain the driver's responsibility.
pub fn seal_stream_v1_short<'bytes, 'credit, P: LongPacketSealing>(
    header: &ShortHeader<'_>,
    chunk: StreamChunk<'_>,
    numbers: &mut PacketNumbers,
    credit: &'credit mut ConnectionSend,
    output: &'bytes mut [u8],
    protection: &P,
) -> Result<SealedStream<'bytes, 'credit>, StreamPacketError<P::Error>> {
    let frame = StreamFrameEncoder::new(chunk.id, chunk.offset, chunk.fin, chunk.data.len())
        .map_err(StreamPacketError::Frame)?;
    let minimum = 4usize
        .checked_add(protection.sample_len())
        .ok_or(StreamPacketError::Seal(SealShortPacketError::ShortSample))?;
    let payload_len = frame
        .encoded_len()
        .max(minimum.saturating_sub(header.width.bytes().saturating_add(protection.tag_len())));
    let size =
        protected_size(header.width, payload_len, protection).map_err(StreamPacketError::Seal)?;
    let required = (1 + header.destination.len())
        .checked_add(size)
        .ok_or(StreamPacketError::Seal(SealShortPacketError::ShortOutput))?;
    let output = output
        .get_mut(..required)
        .ok_or(StreamPacketError::Seal(SealShortPacketError::ShortOutput))?;
    let reservation = credit
        .reserve(chunk.id, chunk.offset, chunk.data.len())
        .map_err(StreamPacketError::Credit)?;
    let number = numbers
        .take_next()
        .ok_or(StreamPacketError::NumberExhausted)?;

    let offset = header.payload_offset();
    let (payload, padding) = frame
        .prepare(&mut output[offset..offset + payload_len])
        .map_err(StreamPacketError::Frame)?;
    payload.copy_from_slice(chunk.data);
    padding.fill(0);
    let len = seal_v1_short_in_place(header, number, payload_len, output, protection)
        .map_err(StreamPacketError::Seal)?;
    Ok(SealedStream {
        bytes: &output[..len],
        number,
        reservation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io};

    struct Sealer {
        // A deterministic sealing probe, not a cryptographic implementation.
        fail: bool,
        last: Cell<Option<PacketNumber>>,
    }

    impl LongPacketSealing for Sealer {
        type Error = io::Error;

        fn sample_len(&self) -> usize {
            16
        }

        fn tag_len(&self) -> usize {
            8
        }

        fn seal_payload(
            &self,
            number: PacketNumber,
            _: &[u8],
            data: &mut [u8],
            tag: &mut [u8],
        ) -> Result<(), Self::Error> {
            self.last.set(Some(number));
            assert_eq!(data.len(), 11, "padding fills the header-protection sample");
            assert!(data[3..].iter().all(|&b| b == 0));
            if self.fail {
                return Err(io::Error::other("test failure"));
            }
            tag.fill(0x5a);
            Ok(())
        }

        fn protect_header(
            &self,
            sample: &[u8],
            _: &mut u8,
            number: &mut [u8],
        ) -> Result<(), Self::Error> {
            assert_eq!(sample.len(), 16);
            assert_eq!(number.len(), 1);
            Ok(())
        }
    }

    #[test]
    fn validates_space_and_credit_before_seal_and_never_uses_a_failed_number_again() {
        let v = |value| VarInt::new(value).unwrap();
        let id = StreamId::new(0).unwrap();
        let header = ShortHeader::new(
            b"dst",
            quic_lattice_model::PacketNumberWidth::One,
            false,
            false,
        )
        .unwrap();
        let mut credit = ConnectionSend::new(v(1), 1);
        credit.register(id, v(1)).unwrap();
        let mut numbers = PacketNumbers::new();
        let mut out = [0xcc; 32];
        let failing = Sealer {
            fail: true,
            last: Cell::new(None),
        };
        let empty = StreamChunk {
            id,
            offset: VarInt::ZERO,
            fin: true,
            data: b"",
        };
        assert!(matches!(
            seal_stream_v1_short(
                &header,
                empty,
                &mut numbers,
                &mut credit,
                &mut out[..8],
                &failing
            ),
            Err(StreamPacketError::Seal(SealShortPacketError::ShortOutput))
        ));
        assert_eq!(out, [0xcc; 32]);
        assert!(matches!(
            seal_stream_v1_short(
                &header,
                StreamChunk {
                    offset: v(2),
                    ..empty
                },
                &mut numbers,
                &mut credit,
                &mut out,
                &failing
            ),
            Err(StreamPacketError::Credit(ConnectionSendError::StreamCredit))
        ));
        assert_eq!(out, [0xcc; 32]);
        assert_eq!(numbers.peek().unwrap().get(), 0);
        assert_eq!(failing.last.get(), None);

        assert!(matches!(
            seal_stream_v1_short(
                &header,
                empty,
                &mut numbers,
                &mut credit,
                &mut out,
                &failing
            ),
            Err(StreamPacketError::Seal(SealShortPacketError::Protection(_)))
        ));
        assert_eq!(credit.used(), VarInt::ZERO);
        assert_eq!(failing.last.get().unwrap().get(), 0);
        let succeeding = Sealer {
            fail: false,
            last: Cell::new(None),
        };
        let datagram = seal_stream_v1_short(
            &header,
            empty,
            &mut numbers,
            &mut credit,
            &mut out,
            &succeeding,
        )
        .unwrap();
        assert_eq!(datagram.number().get(), 1);
        assert_eq!(datagram.as_bytes().len(), 24);
        assert_eq!(datagram.commit(), 0);
        assert_eq!(&out[24..], &[0xcc; 8]);
    }

    #[test]
    fn journal_backpressure_does_not_skip_the_next_number() {
        let v = |value| VarInt::new(value).unwrap();
        let id = StreamId::new(0).unwrap();
        let header = ShortHeader::new(
            b"dst",
            quic_lattice_model::PacketNumberWidth::One,
            false,
            false,
        )
        .unwrap();
        let mut credit = ConnectionSend::new(v(1), 1);
        credit.register(id, v(1)).unwrap();
        let mut numbers = PacketNumbers::new();
        let mut journal = SentPackets::with_exact_history(1, 0);
        let mut out = [0xcc; 32];
        let sealer = Sealer {
            fail: false,
            last: Cell::new(None),
        };
        let empty = StreamChunk {
            id,
            offset: VarInt::ZERO,
            fin: true,
            data: b"",
        };
        let sent = seal_tracked_stream_v1_short(
            &header,
            empty,
            (&mut numbers, &mut credit, &mut journal),
            Duration::ZERO,
            &mut out,
            &sealer,
        )
        .unwrap();
        assert_eq!(sent.number().get(), 0);
        sent.commit();
        let previous = out;
        assert!(matches!(
            seal_tracked_stream_v1_short(
                &header,
                empty,
                (&mut numbers, &mut credit, &mut journal),
                Duration::ZERO,
                &mut out,
                &sealer
            ),
            Err(StreamPacketError::Journal(RecordSendError::Full))
        ));
        assert_eq!(out, previous);
        assert_eq!(numbers.peek().unwrap().get(), 1);
        assert_eq!(sealer.last.get().unwrap().get(), 0);
        journal
            .apply_validated_ack(
                &[quic_lattice_model::AckRange {
                    smallest: 0,
                    largest: 0,
                }],
                |_| {},
            )
            .unwrap();
        let next = seal_tracked_stream_v1_short(
            &header,
            empty,
            (&mut numbers, &mut credit, &mut journal),
            Duration::ZERO,
            &mut out,
            &sealer,
        )
        .unwrap();
        assert_eq!(next.number().get(), 1);
        next.commit();
    }
}

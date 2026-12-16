use core::{fmt, time::Duration};
use quic_lattice_model::{
    PacketNumber, PacketNumberWidth, PacketNumbers, PathAmplification, PathDatagramReservation,
    RecordSendError, SentPacket, SentPacketReservation, SentPackets, V1_MIN_DATAGRAM_BYTES, VarInt,
};
use quic_lattice_wire::{
    CryptoEncodeError, V1LongPrefix, V1PacketKind, crypto_encoded_len, encode_crypto,
};

use super::seal::{LongPacketSealing, SealLongPacketError, protect_in_place, protected_size};

/// Failure preparing a CRYPTO frame in a protected QUIC v1 long packet.
#[derive(Debug)]
pub enum CryptoLongPacketError<E> {
    /// CRYPTO is valid here only in Initial and Handshake, never 0-RTT.
    WrongSpace,
    /// The frame length or offset is not representable.
    Frame(CryptoEncodeError),
    /// This packet-number space cannot send another packet.
    NumberExhausted,
    /// The complete datagram did not fit, or packet protection failed.
    Seal(SealLongPacketError<E>),
}

impl<E: fmt::Display> fmt::Display for CryptoLongPacketError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSpace => out.write_str("QUIC long CRYPTO requires Initial or Handshake"),
            Self::Frame(error) => fmt::Display::fmt(error, out),
            Self::NumberExhausted => out.write_str("QUIC CRYPTO packet numbers exhausted"),
            Self::Seal(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for CryptoLongPacketError<E> {}

/// One complete protected long packet in caller-owned UDP storage.
pub struct SealedCryptoLong<'packet> {
    /// The exact payload to send as one UDP datagram.
    pub bytes: &'packet [u8],
    /// Consumed number in this encryption space.
    pub number: PacketNumber,
}

/// Failure admitting a standalone long CRYPTO datagram.
#[derive(Debug)]
pub enum TrackedCryptoLongError<E> {
    /// Structural preflight or packet protection failed.
    Packet(CryptoLongPacketError<E>),
    /// The path has insufficient credit for the complete padded datagram.
    AmplificationLimited,
    /// The send history refused a new outstanding packet.
    Journal(RecordSendError),
}

impl<E: fmt::Display> fmt::Display for TrackedCryptoLongError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Packet(error) => fmt::Display::fmt(error, out),
            Self::AmplificationLimited => out.write_str("QUIC path amplification limit"),
            Self::Journal(error) => write!(out, "QUIC send journal refused admission: {error:?}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for TrackedCryptoLongError<E> {}

/// Metadata for the sender to associate with its retained TLS output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SentCryptoLong {
    /// Packet number in the selected space.
    pub number: PacketNumber,
    /// Offset in that space's CRYPTO byte stream.
    pub offset: VarInt,
    /// Number of TLS bytes represented, excluding padding and headers.
    pub len: usize,
}

/// One sealed packet holding its path allowance and send-history reservations.
#[must_use = "commit after UDP accepts the whole datagram, or drop when definitely unsent"]
pub struct TrackedCryptoLong<'packet, 'state> {
    packet: SealedCryptoLong<'packet>,
    range: SentCryptoLong,
    path: PathDatagramReservation<'state>,
    journal: SentPacketReservation<'state>,
}

impl TrackedCryptoLong<'_, '_> {
    /// The complete datagram, including any padding.
    pub const fn as_bytes(&self) -> &[u8] {
        self.packet.bytes
    }

    /// Records a fully accepted UDP send and returns the exact CRYPTO range.
    /// Drop only when the datagram is known not to have reached the socket.
    /// Its packet number is consumed regardless.
    pub fn commit(self) -> SentCryptoLong {
        self.path.commit();
        self.journal.commit();
        self.range
    }
}

struct Layout {
    payload_len: usize,
    protected: usize,
    header_len: usize,
    len: usize,
}

fn layout<P: LongPacketSealing>(
    prefix: &V1LongPrefix<'_>,
    width: PacketNumberWidth,
    offset: VarInt,
    crypto_len: usize,
    output_len: usize,
    protection: &P,
) -> Result<Layout, CryptoLongPacketError<P::Error>> {
    if prefix.kind() == V1PacketKind::ZeroRtt {
        return Err(CryptoLongPacketError::WrongSpace);
    }

    let frame = crypto_encoded_len(offset, crypto_len).map_err(CryptoLongPacketError::Frame)?;
    let overhead =
        width
            .bytes()
            .checked_add(protection.tag_len())
            .ok_or(CryptoLongPacketError::Seal(
                SealLongPacketError::ShortOutput,
            ))?;
    let sample_floor =
        4usize
            .checked_add(protection.sample_len())
            .ok_or(CryptoLongPacketError::Seal(
                SealLongPacketError::ShortSample,
            ))?;
    let mut payload_len = frame.max(sample_floor.saturating_sub(overhead));
    if prefix.kind() == V1PacketKind::Initial {
        // Start with the header width at the datagram floor. A very long token
        // can put the actual protected length across the 1-byte varint boundary.
        let header_at_floor = prefix
            .encoded_len(width, V1_MIN_DATAGRAM_BYTES)
            .map_err(|error| CryptoLongPacketError::Seal(SealLongPacketError::Prefix(error)))?;
        payload_len = payload_len.max(
            V1_MIN_DATAGRAM_BYTES
                .saturating_sub(header_at_floor)
                .saturating_sub(overhead),
        );
    }

    let mut protected =
        protected_size(width, payload_len, protection).map_err(CryptoLongPacketError::Seal)?;
    let mut header_len = prefix
        .encoded_len(width, protected)
        .map_err(|error| CryptoLongPacketError::Seal(SealLongPacketError::Prefix(error)))?;
    if prefix.kind() == V1PacketKind::Initial {
        let missing = V1_MIN_DATAGRAM_BYTES.saturating_sub(header_len.saturating_add(protected));
        if missing != 0 {
            payload_len += missing;
            protected += missing;
            header_len = prefix
                .encoded_len(width, protected)
                .map_err(|error| CryptoLongPacketError::Seal(SealLongPacketError::Prefix(error)))?;
        }
    }
    let len = header_len
        .checked_add(protected)
        .ok_or(CryptoLongPacketError::Seal(
            SealLongPacketError::ShortOutput,
        ))?;
    if output_len < len {
        return Err(CryptoLongPacketError::Seal(
            SealLongPacketError::ShortOutput,
        ));
    }
    Ok(Layout {
        payload_len,
        protected,
        header_len,
        len,
    })
}

/// Reserve and protect one standalone Initial or Handshake CRYPTO datagram.
///
/// The state tuple contains the selected space's number allocator and send
/// journal, and the allowance shared by all spaces on the selected path.
/// `sent_at` uses the caller's monotonic recovery epoch. Congestion admission
/// and storage of CRYPTO bytes for retransmission remain with the driver.
pub fn seal_tracked_crypto_v1_long<'packet, 'state, P: LongPacketSealing>(
    prefix: &V1LongPrefix<'_>,
    width: PacketNumberWidth,
    (offset, crypto): (VarInt, &[u8]),
    (numbers, journal, path): (
        &mut PacketNumbers,
        &'state mut SentPackets,
        &'state mut PathAmplification,
    ),
    sent_at: Duration,
    output: &'packet mut [u8],
    protection: &P,
) -> Result<TrackedCryptoLong<'packet, 'state>, TrackedCryptoLongError<P::Error>> {
    let layout = layout(
        prefix,
        width,
        offset,
        crypto.len(),
        output.len(),
        protection,
    )
    .map_err(TrackedCryptoLongError::Packet)?;
    let number = numbers.peek().ok_or(TrackedCryptoLongError::Packet(
        CryptoLongPacketError::NumberExhausted,
    ))?;
    let path = path
        .reserve(layout.len as u64)
        .ok_or(TrackedCryptoLongError::AmplificationLimited)?;
    let journal = journal
        .reserve_ack_eliciting_send(SentPacket { number, sent_at })
        .map_err(TrackedCryptoLongError::Journal)?;
    let packet = seal_preflighted(
        prefix,
        (width, layout),
        (offset, crypto),
        numbers,
        output,
        protection,
    )
    .map_err(TrackedCryptoLongError::Packet)?;
    let range = SentCryptoLong {
        number,
        offset,
        len: crypto.len(),
    };
    Ok(TrackedCryptoLong {
        packet,
        range,
        path,
        journal,
    })
}

/// Encode directly into the final encryption buffer, padding standalone
/// Initial datagrams to the v1 minimum and Handshake only for the sample.
/// Structural refusals do not touch the output or consume numbers. Once
/// protection is attempted, never reuse that number, even after cancellation.
/// Prefer [seal_tracked_crypto_v1_long] when accounting for a socket send.
pub fn seal_crypto_v1_long<'packet, P: LongPacketSealing>(
    prefix: &V1LongPrefix<'_>,
    width: PacketNumberWidth,
    offset: VarInt,
    crypto: &[u8],
    numbers: &mut PacketNumbers,
    output: &'packet mut [u8],
    protection: &P,
) -> Result<SealedCryptoLong<'packet>, CryptoLongPacketError<P::Error>> {
    let layout = layout(
        prefix,
        width,
        offset,
        crypto.len(),
        output.len(),
        protection,
    )?;
    seal_preflighted(
        prefix,
        (width, layout),
        (offset, crypto),
        numbers,
        output,
        protection,
    )
}

fn seal_preflighted<'packet, P: LongPacketSealing>(
    prefix: &V1LongPrefix<'_>,
    (
        width,
        Layout {
            payload_len,
            protected,
            header_len,
            len,
        },
    ): (PacketNumberWidth, Layout),
    (offset, crypto): (VarInt, &[u8]),
    numbers: &mut PacketNumbers,
    output: &'packet mut [u8],
    protection: &P,
) -> Result<SealedCryptoLong<'packet>, CryptoLongPacketError<P::Error>> {
    let output = &mut output[..len];
    let number = numbers
        .peek()
        .ok_or(CryptoLongPacketError::NumberExhausted)?;
    let body = prefix
        .write(width, protected, output)
        .map_err(|error| CryptoLongPacketError::Seal(SealLongPacketError::Prefix(error)))?;
    let padding = encode_crypto(
        offset,
        crypto,
        &mut body[width.bytes()..width.bytes() + payload_len],
    )
    .expect("the frame and its destination were preflighted");
    padding.fill(0);
    let used = numbers.take_next();
    debug_assert_eq!(used, Some(number));
    protect_in_place(output, header_len, number, width, payload_len, protection)
        .map_err(CryptoLongPacketError::Seal)?;
    Ok(SealedCryptoLong {
        bytes: output,
        number,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io};

    struct Probe {
        attempts: Cell<usize>,
        fail: bool,
    }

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
            tag: &mut [u8],
        ) -> Result<(), Self::Error> {
            self.attempts.set(self.attempts.get() + 1);
            if self.fail {
                return Err(io::Error::other("probe refusal"));
            }
            tag.fill(0xad);
            Ok(())
        }
        fn protect_header(&self, _: &[u8], _: &mut u8, _: &mut [u8]) -> Result<(), Self::Error> {
            Ok(())
        }
    }

    #[test]
    fn tracked_initial_reserves_padded_bytes_and_records_only_accepted_sends() {
        use quic_lattice_model::{AckRange, ApplyAckError};

        let prefix =
            V1LongPrefix::new(V1PacketKind::Initial, b"server00", b"client00", &[]).unwrap();
        let width = PacketNumberWidth::Two;
        let offset = VarInt::new(65).unwrap();
        let sent_at = Duration::from_millis(12);
        let mut numbers = PacketNumbers::new();
        let mut journal = SentPackets::with_exact_history(1, 1);
        let mut path = PathAmplification::unvalidated();
        let mut out = [0x5a; 1200];
        let probe = Probe {
            attempts: Cell::new(0),
            fail: false,
        };
        let failing = Probe {
            attempts: Cell::new(0),
            fail: true,
        };
        let send = |numbers, journal, path, output, protection| {
            seal_tracked_crypto_v1_long(
                &prefix,
                width,
                (offset, b"hi"),
                (numbers, journal, path),
                sent_at,
                output,
                protection,
            )
        };

        path.receive_attributed(399);
        assert!(matches!(
            send(&mut numbers, &mut journal, &mut path, &mut out, &probe),
            Err(TrackedCryptoLongError::AmplificationLimited)
        ));
        assert_eq!(path.remaining(), Some(1197));
        path.receive_attributed(401);
        assert!(matches!(
            seal_tracked_crypto_v1_long(
                &prefix,
                width,
                (offset, b"hi"),
                (&mut numbers, &mut journal, &mut path),
                sent_at,
                &mut out[..1199],
                &probe
            ),
            Err(TrackedCryptoLongError::Packet(CryptoLongPacketError::Seal(
                SealLongPacketError::ShortOutput
            )))
        ));
        assert_eq!(out, [0x5a; 1200]);
        assert_eq!(numbers.peek().unwrap().get(), 0);
        assert_eq!(probe.attempts.get(), 0);
        assert!(matches!(
            seal_tracked_crypto_v1_long(
                &prefix,
                width,
                (offset, b"hi"),
                (&mut numbers, &mut journal, &mut path),
                sent_at,
                &mut out,
                &failing
            ),
            Err(TrackedCryptoLongError::Packet(CryptoLongPacketError::Seal(
                SealLongPacketError::Protection(_)
            )))
        ));
        assert_eq!(numbers.peek().unwrap().get(), 1);
        {
            let unsent = seal_tracked_crypto_v1_long(
                &prefix,
                width,
                (offset, b"hi"),
                (&mut numbers, &mut journal, &mut path),
                sent_at,
                &mut out,
                &probe,
            )
            .unwrap();
            assert_eq!(unsent.as_bytes().len(), 1200);
        }
        assert_eq!(numbers.peek().unwrap().get(), 2);
        assert_eq!(journal.outstanding().len(), 0);
        assert_eq!(path.remaining(), Some(2400));

        let sent = seal_tracked_crypto_v1_long(
            &prefix,
            width,
            (offset, b"hi"),
            (&mut numbers, &mut journal, &mut path),
            sent_at,
            &mut out,
            &probe,
        )
        .unwrap()
        .commit();
        assert_eq!((sent.number.get(), sent.offset, sent.len), (2, offset, 2));
        assert_eq!(path.remaining(), Some(1200));
        assert_eq!(journal.last_ack_eliciting_send(), Some(sent_at));
        assert_eq!(journal.outstanding().next().unwrap().number, sent.number);
        let previous = out;
        assert!(matches!(
            seal_tracked_crypto_v1_long(
                &prefix,
                width,
                (offset, b"hi"),
                (&mut numbers, &mut journal, &mut path),
                sent_at,
                &mut out,
                &probe
            ),
            Err(TrackedCryptoLongError::Journal(RecordSendError::Full))
        ));
        assert_eq!(path.remaining(), Some(1200));
        assert_eq!(numbers.peek().unwrap().get(), 3);
        assert_eq!(probe.attempts.get(), 2);
        assert_eq!(out, previous);
        for number in [0, 1] {
            assert_eq!(
                journal.apply_validated_ack(
                    &[AckRange {
                        smallest: number,
                        largest: number
                    }],
                    |_| unreachable!()
                ),
                Err(ApplyAckError::AcknowledgesUnsent)
            );
        }
    }

    #[test]
    fn pads_through_the_initial_protected_length_varint_boundary() {
        let data = b"hi";
        let offset = VarInt::new(0).unwrap();
        let width = PacketNumberWidth::Two;
        let probe = Probe {
            attempts: Cell::new(0),
            fail: false,
        };
        let mut numbers = PacketNumbers::new();
        let token = [0; 1190];
        let mut out = [0; 1300];
        let minimum_protected = crypto_encoded_len(offset, data.len()).unwrap() + 2 + 16;
        for token_len in 1090..1190 {
            let prefix = V1LongPrefix::new(
                V1PacketKind::Initial,
                b"server00",
                b"client00",
                &token[..token_len],
            )
            .unwrap();
            let minimum = (minimum_protected..1200)
                .map(|protected| prefix.encoded_len(width, protected).unwrap() + protected)
                .find(|&len| len >= 1200)
                .unwrap();
            let sealed =
                seal_crypto_v1_long(&prefix, width, offset, data, &mut numbers, &mut out, &probe)
                    .unwrap();
            assert_eq!(sealed.bytes.len(), minimum, "token length {token_len}");
        }
    }

    #[test]
    fn preflights_complete_initial_before_number_and_keeps_failed_seal_numbers_consumed() {
        let mut numbers = PacketNumbers::new();
        let initial =
            V1LongPrefix::new(V1PacketKind::Initial, b"server00", b"client00", &[]).unwrap();
        let early =
            V1LongPrefix::new(V1PacketKind::ZeroRtt, b"server00", b"client00", &[]).unwrap();
        let mut out = [0x5a; 1220];
        let offset = VarInt::new(0).unwrap();
        let width = PacketNumberWidth::Two;
        let probe = Probe {
            attempts: Cell::new(0),
            fail: true,
        };
        assert!(matches!(
            seal_crypto_v1_long(
                &initial,
                width,
                offset,
                b"hi",
                &mut numbers,
                &mut out[..1199],
                &probe
            ),
            Err(CryptoLongPacketError::Seal(
                SealLongPacketError::ShortOutput
            ))
        ));
        assert!(matches!(
            seal_crypto_v1_long(&early, width, offset, b"hi", &mut numbers, &mut out, &probe),
            Err(CryptoLongPacketError::WrongSpace)
        ));
        assert_eq!(numbers.peek().unwrap().get(), 0);
        assert_eq!(probe.attempts.get(), 0);
        assert_eq!(out, [0x5a; 1220]);
        assert!(matches!(
            seal_crypto_v1_long(
                &initial,
                width,
                offset,
                b"hi",
                &mut numbers,
                &mut out,
                &probe
            ),
            Err(CryptoLongPacketError::Seal(
                SealLongPacketError::Protection(_)
            ))
        ));
        assert_eq!(numbers.peek().unwrap().get(), 1);
        let ready = Probe {
            attempts: Cell::new(0),
            fail: false,
        };
        let sealed = seal_crypto_v1_long(
            &initial,
            width,
            offset,
            b"hi",
            &mut numbers,
            &mut out,
            &ready,
        )
        .unwrap();
        assert_eq!((sealed.bytes.len(), sealed.number.get()), (1200, 1));
        assert_eq!(numbers.peek().unwrap().get(), 2);
        assert_eq!(&out[1200..], &[0x5a; 20]);
    }
}

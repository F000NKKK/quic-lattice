use core::fmt;
use quic_lattice_model::{
    PacketNumber, PacketNumberWidth, PacketNumbers, V1_MIN_DATAGRAM_BYTES, VarInt,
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

/// Encode directly into the final encryption buffer, padding standalone
/// Initial datagrams to the v1 minimum and Handshake only for the sample.
/// Structural refusals do not touch the output or consume numbers. Once
/// protection is attempted, never reuse that number, even after cancellation.
/// The driver selects the offset, packet space/keys, MTU slice, and maintains
/// outstanding CRYPTO ranges, address amplification and congestion limits.
pub fn seal_crypto_v1_long<'packet, P: LongPacketSealing>(
    prefix: &V1LongPrefix<'_>,
    width: PacketNumberWidth,
    offset: VarInt,
    crypto: &[u8],
    numbers: &mut PacketNumbers,
    output: &'packet mut [u8],
    protection: &P,
) -> Result<SealedCryptoLong<'packet>, CryptoLongPacketError<P::Error>> {
    if prefix.kind() == V1PacketKind::ZeroRtt {
        return Err(CryptoLongPacketError::WrongSpace);
    }

    let frame = crypto_encoded_len(offset, crypto.len()).map_err(CryptoLongPacketError::Frame)?;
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
    let output = output.get_mut(..len).ok_or(CryptoLongPacketError::Seal(
        SealLongPacketError::ShortOutput,
    ))?;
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

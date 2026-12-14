use core::fmt;
use quic_lattice_model::VarInt;

use crate::frame::{CRYPTO_FRAME_TYPE, in_stream_bounds};

/// An error encoding a QUIC v1 CRYPTO frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoEncodeError {
    /// The frame extends past the 62-bit byte offset limit.
    Range,
    /// The output cannot hold the full encoded frame.
    ShortOutput,
}

impl fmt::Display for CryptoEncodeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Range => "QUIC CRYPTO data exceeds the 62-bit stream bound",
            Self::ShortOutput => "insufficient output space for QUIC CRYPTO frame",
        })
    }
}

impl std::error::Error for CryptoEncodeError {}

/// Size of a canonical CRYPTO frame including its data, per RFC 9000 §19.6.
pub fn crypto_encoded_len(offset: VarInt, data_len: usize) -> Result<usize, CryptoEncodeError> {
    layout(offset, data_len).map(|(_, size)| size)
}

/// Writes exactly one QUIC CRYPTO frame and returns the unwritten suffix.
///
/// The caller chooses the correct packet encryption level (never 0-RTT).
/// This does not encrypt, save, or reorder handshake data. Failure leaves
/// the entire output unchanged.
pub fn encode_crypto<'a>(
    offset: VarInt,
    data: &[u8],
    output: &'a mut [u8],
) -> Result<&'a mut [u8], CryptoEncodeError> {
    let (length, size) = layout(offset, data.len())?;
    let (frame, remaining) = output
        .split_at_mut_checked(size)
        .ok_or(CryptoEncodeError::ShortOutput)?;
    frame[0] = CRYPTO_FRAME_TYPE;
    let tail = offset
        .encode(&mut frame[1..])
        .expect("offset width was included");
    let payload = length.encode(tail).expect("length width was included");
    payload.copy_from_slice(data);
    Ok(remaining)
}

fn layout(offset: VarInt, data_len: usize) -> Result<(VarInt, usize), CryptoEncodeError> {
    let length = u64::try_from(data_len)
        .ok()
        .and_then(VarInt::new)
        .filter(|&length| in_stream_bounds(offset, length))
        .ok_or(CryptoEncodeError::Range)?;
    let fields = 1 + offset.minimum_width().bytes() + length.minimum_width().bytes();
    let size = fields
        .checked_add(data_len)
        .ok_or(CryptoEncodeError::ShortOutput)?;
    Ok((length, size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FrameRef;

    #[test]
    fn writes_the_crypto_frame_from_rfc9001_server_initial() {
        // RFC 9001 Appendix A.3: plaintext CRYPTO frame, excluding the preceding ACK.
        let fixture = [
            6, 0, 0x40, 0x5a, 0x02, 0x00, 0x00, 0x56, 0x03, 0x03, 0xee, 0xfc, 0xe7, 0xf7, 0xb3,
            0x7b, 0xa1, 0xd1, 0x63, 0x2e, 0x96, 0x67, 0x78, 0x25, 0xdd, 0xf7, 0x39, 0x88, 0xcf,
            0xc7, 0x98, 0x25, 0xdf, 0x56, 0x6d, 0xc5, 0x43, 0x0b, 0x9a, 0x04, 0x5a, 0x12, 0x00,
            0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 0x9d,
            0x3c, 0x94, 0x0d, 0x89, 0x69, 0x0b, 0x84, 0xd0, 0x8a, 0x60, 0x99, 0x3c, 0x14, 0x4e,
            0xca, 0x68, 0x4d, 0x10, 0x81, 0x28, 0x7c, 0x83, 0x4d, 0x53, 0x11, 0xbc, 0xf3, 0x2b,
            0xb9, 0xda, 0x1a, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04,
        ];
        let mut bytes = [0xaa; 100];
        let (parsed, _) = FrameRef::parse(&fixture).unwrap();
        let FrameRef::Crypto { offset, data } = parsed else {
            panic!("expected CRYPTO")
        };
        assert_eq!(crypto_encoded_len(offset, data.len()), Ok(fixture.len()));
        let rest = encode_crypto(offset, data, &mut bytes).unwrap();
        assert_eq!(rest, &[0xaa; 6]);
        rest[0] = 1;
        assert_eq!(&bytes[..fixture.len()], fixture);
        let (parsed_again, tail) = FrameRef::parse(&bytes[..fixture.len() + 1]).unwrap();
        assert_eq!(parsed_again, parsed);
        assert_eq!(tail, [1]);
    }

    #[test]
    fn reassembles_frames_per_encryption_level_with_identical_offsets() {
        use quic_lattice_model::ReceiveWindow;
        let mut initial_bytes = [0; 16];
        let mut initial_marks = [0; 2];
        let mut handshake_bytes = [0; 16];
        let mut handshake_marks = [0; 2];
        let mut initial = ReceiveWindow::new(&mut initial_bytes, &mut initial_marks).unwrap();
        let mut handshake = ReceiveWindow::new(&mut handshake_bytes, &mut handshake_marks).unwrap();
        let mut out = [0xcc; 16];
        for (is_initial, offset, data, expected) in [
            (true, 6, &b"hello"[..], &b""[..]),
            (false, 0, &b"cert"[..], &b"cert"[..]),
            (true, 6, &b"hello"[..], &b""[..]),
            (true, 0, &b"server"[..], &b"serverhello"[..]),
        ] {
            let window = if is_initial {
                &mut initial
            } else {
                &mut handshake
            };
            let offset = VarInt::new(offset).unwrap();
            let mut encoded = [0; 32];
            let rest = encode_crypto(offset, data, &mut encoded).unwrap().len();
            let n = encoded.len() - rest;
            let (FrameRef::Crypto { offset, data }, remaining) =
                FrameRef::parse(&encoded[..n]).unwrap()
            else {
                panic!("expected CRYPTO")
            };
            assert!(remaining.is_empty());
            window.insert(offset, data).unwrap();
            let n = window.read(&mut out);
            assert_eq!(&out[..n], expected);
        }
        assert_eq!(initial.next_offset().get(), 11);
        assert_eq!(handshake.next_offset().get(), 4);
    }

    #[test]
    fn length_fields_cross_every_practical_width_boundary() {
        for size in [0, 1, 63, 64, 16_383, 16_384] {
            let data = vec![0x1e; size];
            for n in [
                0,
                63,
                64,
                16_383,
                16_384,
                (1 << 30) - 1,
                1 << 30,
                VarInt::MAX - size as u64,
            ] {
                let offset = VarInt::new(n).unwrap();
                let len = crypto_encoded_len(offset, size).unwrap();
                let mut out = vec![0x7e; len];
                assert_eq!(encode_crypto(offset, &data, &mut out).unwrap().len(), 0);
                assert_eq!(
                    FrameRef::parse(&out),
                    Ok((
                        FrameRef::Crypto {
                            offset,
                            data: &data
                        },
                        &[][..]
                    ))
                );
            }
        }
    }

    #[test]
    fn invalid_offset_and_all_short_buffers_leave_output_untouched() {
        let data = [1, 2, 3];
        let offset = VarInt::new(1 << 30).unwrap();
        let len = crypto_encoded_len(offset, data.len()).unwrap();
        for n in 0..len {
            let mut out = vec![0xff; n];
            assert_eq!(
                encode_crypto(offset, &data, &mut out),
                Err(CryptoEncodeError::ShortOutput)
            );
            assert!(out.iter().all(|&b| b == 0xff));
        }
        let mut out = [0xff; 20];
        let offset = VarInt::new(VarInt::MAX).unwrap();
        assert_eq!(crypto_encoded_len(offset, 1), Err(CryptoEncodeError::Range));
        assert_eq!(
            encode_crypto(offset, &data, &mut out),
            Err(CryptoEncodeError::Range)
        );
        assert_eq!(out, [0xff; 20]);
        assert_eq!(encode_crypto(offset, &[], &mut out).unwrap().len(), 10);
    }
}

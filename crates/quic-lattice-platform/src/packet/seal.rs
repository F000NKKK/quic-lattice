use core::fmt;
use quic_lattice_model::{PacketNumber, PacketNumberWidth, V1_MIN_DATAGRAM_BYTES};
use quic_lattice_wire::{V1LongPrefix, V1PrefixWriteError};

/// Header and payload protection for an outgoing QUIC packet space.
pub trait LongPacketSealing {
    /// An error from the cryptographic provider.
    type Error: std::error::Error + 'static;
    /// Length of the ciphertext sample used for header protection.
    fn sample_len(&self) -> usize;
    /// Length of the appended packet authentication tag.
    fn tag_len(&self) -> usize;
    /// Encrypts the payload and writes the configured tag to `tag`.
    fn seal_payload(
        &self,
        number: PacketNumber,
        header: &[u8],
        payload: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Self::Error>;
    /// Adds protection to the first byte and exactly the encoded number bytes.
    fn protect_header(
        &self,
        sample: &[u8],
        first: &mut u8,
        number: &mut [u8],
    ) -> Result<(), Self::Error>;
}

/// Why a length-bounded long packet could not be written.
#[derive(Debug)]
pub enum SealLongPacketError<E> {
    /// The packet fields cannot be serialized.
    Prefix(V1PrefixWriteError),
    /// The packet has too little ciphertext for the header-protection sample.
    ShortSample,
    /// The caller's output cannot hold the full packet.
    ShortOutput,
    /// Encryption or header protection failed.
    Protection(E),
}

impl<E: fmt::Display> fmt::Display for SealLongPacketError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prefix(error) => fmt::Display::fmt(error, out),
            Self::ShortSample => {
                out.write_str("QUIC packet is too short for the header-protection sample")
            }
            Self::ShortOutput => out.write_str("insufficient output space for QUIC packet"),
            Self::Protection(error) => write!(out, "QUIC packet protection failed: {error}"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for SealLongPacketError<E> {}

/// Writes and protects one QUIC v1 length-bounded long packet, returning its size.
///
/// The caller chooses the correct packet-number width and unique number in
/// this encryption space, provides any required PADDING frames, and enforces
/// UDP datagram size and amplification limits. Output bytes beyond the
/// packet are unchanged. Structural errors leave all output untouched;
/// discard output on a provider error.
pub fn seal_v1_long<P: LongPacketSealing>(
    prefix: &V1LongPrefix<'_>,
    number: PacketNumber,
    width: PacketNumberWidth,
    payload: &[u8],
    output: &mut [u8],
    protection: &P,
) -> Result<usize, SealLongPacketError<P::Error>> {
    let protected = protected_size(width, payload.len(), protection)?;
    let offset = prefix
        .encoded_len(width, protected)
        .map_err(SealLongPacketError::Prefix)?;
    let len = offset
        .checked_add(protected)
        .ok_or(SealLongPacketError::ShortOutput)?;
    let packet = output
        .get_mut(..len)
        .ok_or(SealLongPacketError::ShortOutput)?;
    prefix
        .write(width, protected, packet)
        .map_err(SealLongPacketError::Prefix)?;
    let start = offset + width.bytes();
    packet[start..start + payload.len()].copy_from_slice(payload);
    protect_in_place(packet, offset, number, width, payload.len(), protection)?;
    Ok(len)
}

pub(super) struct LongLayout {
    pub(super) payload_len: usize,
    pub(super) protected: usize,
    pub(super) header_len: usize,
    pub(super) len: usize,
}

/// Shared sizing for long CRYPTO and ACK payloads, including the Initial
/// datagram floor and the protected-length varint boundary.
pub(super) fn layout_long<P: LongPacketSealing>(
    prefix: &V1LongPrefix<'_>,
    width: PacketNumberWidth,
    frame: usize,
    output_len: usize,
    (pad_initial, pad_sample): (bool, bool),
    protection: &P,
) -> Result<LongLayout, SealLongPacketError<P::Error>> {
    let overhead = width
        .bytes()
        .checked_add(protection.tag_len())
        .ok_or(SealLongPacketError::ShortOutput)?;
    let sample_floor = 4usize
        .checked_add(protection.sample_len())
        .ok_or(SealLongPacketError::ShortSample)?;
    let mut payload_len = if pad_sample {
        frame.max(sample_floor.saturating_sub(overhead))
    } else {
        frame
    };
    if pad_initial {
        // Start with the header width at the datagram floor. A very long token
        // can put the actual protected length across the 1-byte varint boundary.
        let header_at_floor = prefix
            .encoded_len(width, V1_MIN_DATAGRAM_BYTES)
            .map_err(SealLongPacketError::Prefix)?;
        payload_len = payload_len.max(
            V1_MIN_DATAGRAM_BYTES
                .saturating_sub(header_at_floor)
                .saturating_sub(overhead),
        );
    }

    let mut protected = protected_size(width, payload_len, protection)?;
    let mut header_len = prefix
        .encoded_len(width, protected)
        .map_err(SealLongPacketError::Prefix)?;
    if pad_initial {
        let missing = V1_MIN_DATAGRAM_BYTES.saturating_sub(header_len.saturating_add(protected));
        if missing != 0 {
            payload_len += missing;
            protected += missing;
            header_len = prefix
                .encoded_len(width, protected)
                .map_err(SealLongPacketError::Prefix)?;
        }
    }
    let len = header_len
        .checked_add(protected)
        .ok_or(SealLongPacketError::ShortOutput)?;
    if output_len < len {
        return Err(SealLongPacketError::ShortOutput);
    }
    Ok(LongLayout {
        payload_len,
        protected,
        header_len,
        len,
    })
}

pub(super) fn protected_size<P: LongPacketSealing>(
    width: PacketNumberWidth,
    payload_len: usize,
    protection: &P,
) -> Result<usize, SealLongPacketError<P::Error>> {
    let protected = width
        .bytes()
        .checked_add(payload_len)
        .and_then(|n| n.checked_add(protection.tag_len()))
        .ok_or(SealLongPacketError::Prefix(V1PrefixWriteError::Length))?;
    if protected
        .checked_sub(4)
        .is_none_or(|available| available < protection.sample_len())
    {
        return Err(SealLongPacketError::ShortSample);
    }
    Ok(protected)
}

pub(super) fn protect_in_place<P: LongPacketSealing>(
    packet: &mut [u8],
    offset: usize,
    number: PacketNumber,
    width: PacketNumberWidth,
    payload_len: usize,
    protection: &P,
) -> Result<(), SealLongPacketError<P::Error>> {
    let width_bytes = width.bytes();
    let number_at = &mut packet[offset..offset + width_bytes];
    number_at.copy_from_slice(&number.get().to_be_bytes()[8 - width_bytes..]);
    let (header, encrypted) = packet.split_at_mut(offset + width_bytes);
    let (body, tag) = encrypted.split_at_mut(payload_len);
    protection
        .seal_payload(number, header, body, tag)
        .map_err(SealLongPacketError::Protection)?;

    let (header, sample_and_suffix) = packet.split_at_mut(offset + 4);
    let (first, rest) = header
        .split_first_mut()
        .expect("a v1 prefix contains a first byte");
    protection
        .protect_header(
            &sample_and_suffix[..protection.sample_len()],
            first,
            &mut rest[offset - 1..offset - 1 + width_bytes],
        )
        .map_err(SealLongPacketError::Protection)
}

/// Adapter for local-direction keys supplied by TLS Lattice.
#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
pub struct RustlsPacketSealer<'a>(pub &'a tls_lattice::rustls::quic::DirectionalKeys);

#[cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]
impl LongPacketSealing for RustlsPacketSealer<'_> {
    type Error = tls_lattice::rustls::quic::Error;

    fn sample_len(&self) -> usize {
        self.0.header.sample_len()
    }
    fn tag_len(&self) -> usize {
        self.0.packet.tag_len()
    }

    fn seal_payload(
        &self,
        number: PacketNumber,
        header: &[u8],
        payload: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Self::Error> {
        if tag.len() != self.tag_len() {
            return Err(Self::Error::EncryptError);
        }
        let value = self
            .0
            .packet
            .encrypt_in_place(number.get(), header, payload)?;
        tag.copy_from_slice(value.as_ref());
        Ok(())
    }

    fn protect_header(
        &self,
        sample: &[u8],
        first: &mut u8,
        number: &mut [u8],
    ) -> Result<(), Self::Error> {
        self.0.header.encrypt_in_place(sample, first, number)
    }
}

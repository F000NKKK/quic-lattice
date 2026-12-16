use core::{fmt, iter::FusedIterator};
use quic_lattice_model::VarInt;

/// One structurally complete QUIC v1 transport parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportParameter<'a> {
    /// Identifier encoded as a QUIC variable-length integer.
    pub id: VarInt,
    /// Exact parameter bytes, borrowed from the TLS extension.
    pub value: &'a [u8],
}

impl TransportParameter<'_> {
    pub(crate) fn varint_value(self) -> Option<VarInt> {
        let (value, _, suffix) = VarInt::decode(self.value).ok()?;
        suffix.is_empty().then_some(value)
    }
}

/// A transport parameter's wire boundary could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportParameterError {
    /// The input ended inside the identifier.
    TruncatedId,
    /// The input ended before the complete length field.
    TruncatedLength,
    /// The declared value does not fit in the remaining input.
    TruncatedValue,
}

impl fmt::Display for TransportParameterError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::TruncatedId => "truncated QUIC transport parameter ID",
            Self::TruncatedLength => "truncated QUIC transport parameter length",
            Self::TruncatedValue => "truncated QUIC transport parameter value",
        })
    }
}

impl std::error::Error for TransportParameterError {}

/// Allocation-free wire-order iteration over an RFC 9000 §18 extension.
///
/// This checks framing only, not duplicate IDs, value semantics or endpoint
/// roles. An invalid boundary is reported once, and the iterator does not
/// attempt to resynchronize. Empty values and unknown IDs retain their bytes.
pub struct TransportParameters<'a> {
    tail: &'a [u8],
}

impl<'a> TransportParameters<'a> {
    /// Borrows an entire QUIC transport-parameters extension.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { tail: bytes }
    }
}

impl<'a> Iterator for TransportParameters<'a> {
    type Item = Result<TransportParameter<'a>, TransportParameterError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.tail.is_empty() {
            return None;
        }
        let bytes = core::mem::take(&mut self.tail);
        Some(decode_one(bytes).map(|(parameter, rest)| {
            self.tail = rest;
            parameter
        }))
    }
}

impl FusedIterator for TransportParameters<'_> {}

fn decode_one(bytes: &[u8]) -> Result<(TransportParameter<'_>, &[u8]), TransportParameterError> {
    let (id, _, rest) = VarInt::decode(bytes).map_err(|_| TransportParameterError::TruncatedId)?;
    let (length, _, rest) =
        VarInt::decode(rest).map_err(|_| TransportParameterError::TruncatedLength)?;
    let length =
        usize::try_from(length.get()).map_err(|_| TransportParameterError::TruncatedValue)?;
    let (value, rest) = rest
        .split_at_checked(length)
        .ok_or(TransportParameterError::TruncatedValue)?;
    Ok((TransportParameter { id, value }, rest))
}

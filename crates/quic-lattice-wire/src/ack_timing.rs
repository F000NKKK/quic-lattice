use core::fmt;
use quic_lattice_model::{AckTiming, VarInt};

use crate::{TransportParameterError, TransportParameters};

/// Why an ACK timing parameter could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckTimingError {
    /// A TLV boundary is invalid.
    Framing(TransportParameterError),
    /// An ACK timing parameter is repeated.
    Duplicate(VarInt),
    /// An ACK timing field is not exactly one complete varint or exceeds its bound.
    InvalidValue(VarInt),
}

impl fmt::Display for AckTimingError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Framing(error) => fmt::Display::fmt(error, out),
            Self::Duplicate(id) => write!(out, "duplicate QUIC ACK parameter {}", id.get()),
            Self::InvalidValue(id) => {
                write!(out, "invalid value for QUIC ACK parameter {}", id.get())
            }
        }
    }
}

impl std::error::Error for AckTimingError {}

/// Reads `ack_delay_exponent` and `max_ack_delay` from borrowed TLS extension
/// bytes without allocating. Absent fields use the QUIC v1 defaults.
/// This does not authenticate the extension or validate unrelated parameters.
pub fn decode_ack_timing(bytes: &[u8]) -> Result<AckTiming, AckTimingError> {
    let defaults = AckTiming::DEFAULT;
    let (mut exponent, mut max) = (
        u64::from(defaults.exponent()),
        defaults.max_delay().as_millis() as u64,
    );
    let mut seen = 0u8;
    for parameter in TransportParameters::new(bytes) {
        let param = parameter.map_err(AckTimingError::Framing)?;
        let (slot, flag, bound) = match param.id.get() {
            0x0a => (&mut exponent, 1, AckTiming::MAX_EXPONENT),
            0x0b => (&mut max, 2, AckTiming::MAX_DELAY_MS),
            _ => continue,
        };
        if seen & flag != 0 {
            return Err(AckTimingError::Duplicate(param.id));
        }
        let (n, _, suffix) =
            VarInt::decode(param.value).map_err(|_| AckTimingError::InvalidValue(param.id))?;
        if !suffix.is_empty() || n.get() > bound {
            return Err(AckTimingError::InvalidValue(param.id));
        }
        *slot = n.get();
        seen |= flag;
    }
    Ok(AckTiming::new(exponent, max).expect("ACK timing fields were range checked"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_independent_overrides() {
        assert_eq!(decode_ack_timing(&[]), Ok(AckTiming::DEFAULT));
        assert_eq!(
            decode_ack_timing(&[0x0a, 1, 0]),
            Ok(AckTiming::new(0, 25).unwrap())
        );
        assert_eq!(
            decode_ack_timing(&[0x0b, 1, 0]),
            Ok(AckTiming::new(3, 0).unwrap())
        );
        assert_eq!(
            decode_ack_timing(&[0x0b, 2, 0x7f, 0xff, 0x0f, 0, 0x0a, 1, 20]),
            Ok(AckTiming::new(20, 16383).unwrap())
        );
    }

    #[test]
    fn rejects_duplicates_even_with_different_varint_widths() {
        assert_eq!(
            decode_ack_timing(&[0x0a, 1, 3, 0x40, 0x0a, 1, 3]),
            Err(AckTimingError::Duplicate(VarInt::new(10).unwrap())),
        );
        assert_eq!(
            decode_ack_timing(&[0x0b, 1, 25, 0x0b, 1, 1]),
            Err(AckTimingError::Duplicate(VarInt::new(11).unwrap())),
        );
    }

    #[test]
    fn rejects_invalid_lengths_and_bounds() {
        for bytes in [
            &[0x0a, 0][..],
            &[0x0a, 2, 0, 0],
            &[0x0a, 1, 0x40],
            &[0x0a, 1, 21],
        ] {
            assert_eq!(
                decode_ack_timing(bytes),
                Err(AckTimingError::InvalidValue(VarInt::new(10).unwrap()))
            );
        }
        assert_eq!(
            decode_ack_timing(&[0x0b, 4, 0x80, 0, 0x40, 0]),
            Err(AckTimingError::InvalidValue(VarInt::new(11).unwrap()))
        );
        assert_eq!(
            decode_ack_timing(&[0x0f, 2, 0]),
            Err(AckTimingError::Framing(
                TransportParameterError::TruncatedValue
            ))
        );
    }
}

use core::{fmt, time::Duration};

use crate::{TransportParameterError, TransportParameters};

/// Why an advertised QUIC idle timeout could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdleTimeoutError {
    /// A transport parameter's wire boundary was invalid.
    Framing(TransportParameterError),
    /// The idle-timeout parameter occurred more than once.
    Duplicate,
    /// Its value was not exactly one complete QUIC variable-length integer.
    InvalidValue,
}

impl fmt::Display for IdleTimeoutError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Framing(error) => fmt::Display::fmt(error, out),
            Self::Duplicate => out.write_str("duplicate QUIC max_idle_timeout"),
            Self::InvalidValue => out.write_str("invalid QUIC max_idle_timeout"),
        }
    }
}

impl std::error::Error for IdleTimeoutError {}

/// Reads the endpoint's RFC 9000 §18.2 `max_idle_timeout` offer in milliseconds.
/// An omitted parameter is equivalent to zero. This borrows and scans the
/// whole extension without allocation. The driver must authenticate the TLS
/// exchange and validate the semantics of other parameters before use.
pub fn decode_max_idle_timeout(bytes: &[u8]) -> Result<Duration, IdleTimeoutError> {
    let mut offer = None;
    for parameter in TransportParameters::new(bytes) {
        let parameter = parameter.map_err(IdleTimeoutError::Framing)?;
        if parameter.id.get() != 0x01 {
            continue;
        }
        if offer.is_some() {
            return Err(IdleTimeoutError::Duplicate);
        }
        let value = parameter
            .varint_value()
            .ok_or(IdleTimeoutError::InvalidValue)?;
        offer = Some(Duration::from_millis(value.get()));
    }
    Ok(offer.unwrap_or(Duration::ZERO))
}

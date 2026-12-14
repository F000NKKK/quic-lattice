use core::fmt;
use quic_lattice_model::{InitialCredit, MAX_STREAM_COUNT, VarInt};

/// Failure reading one of QUIC's initial flow-credit parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialCreditError {
    /// A parameter ID, length or value ended before its declared boundary.
    Truncated,
    /// A supported flow-credit parameter appeared more than once.
    Duplicate(VarInt),
    /// A supported parameter did not contain exactly one variable-length integer.
    InvalidValue(VarInt),
    /// A cumulative stream limit exceeded 2^60.
    StreamCount(VarInt),
}

impl fmt::Display for InitialCreditError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => out.write_str("truncated QUIC transport parameter"),
            Self::Duplicate(id) => write!(out, "duplicate QUIC flow parameter {}", id.get()),
            Self::InvalidValue(id) => {
                write!(out, "invalid value for QUIC flow parameter {}", id.get())
            }
            Self::StreamCount(id) => write!(out, "QUIC flow parameter {} exceeds 2^60", id.get()),
        }
    }
}

impl std::error::Error for InitialCreditError {}

/// Reads the six QUIC v1 initial flow-control parameters (RFC 9000 §18.2).
///
/// Reads bounded TLV fields directly from the provided TLS extension bytes.
/// Other parameters are skipped by length and **not** validated here. The
/// caller is responsible for authenticating the handshake and validating the
/// rest of the extension, including duplicate non-flow parameters and rules
/// depending on endpoint role or connection IDs.
pub fn decode_initial_credit(mut bytes: &[u8]) -> Result<InitialCredit, InitialCreditError> {
    let mut credit = InitialCredit::default();
    let mut seen = 0u8;
    while !bytes.is_empty() {
        let (id, _, rest) = VarInt::decode(bytes).map_err(|_| InitialCreditError::Truncated)?;
        let (size, _, rest) = VarInt::decode(rest).map_err(|_| InitialCreditError::Truncated)?;
        let size = usize::try_from(size.get()).map_err(|_| InitialCreditError::Truncated)?;
        let (value, rest) = rest
            .split_at_checked(size)
            .ok_or(InitialCreditError::Truncated)?;
        bytes = rest;

        let slot = match id.get() {
            4 => &mut credit.max_data,
            5 => &mut credit.bidi_local,
            6 => &mut credit.bidi_remote,
            7 => &mut credit.uni,
            8 => &mut credit.streams_bidi,
            9 => &mut credit.streams_uni,
            _ => continue,
        };
        let flag = 1u8 << (id.get() - 4);
        if seen & flag != 0 {
            return Err(InitialCreditError::Duplicate(id));
        }
        let (value, _, suffix) =
            VarInt::decode(value).map_err(|_| InitialCreditError::InvalidValue(id))?;
        if !suffix.is_empty() {
            return Err(InitialCreditError::InvalidValue(id));
        }
        if id.get() >= 8 && value.get() > MAX_STREAM_COUNT {
            return Err(InitialCreditError::StreamCount(id));
        }
        *slot = value;
        seen |= flag;
    }
    Ok(credit)
}

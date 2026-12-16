use core::fmt;

use crate::FrameError;

pub(crate) const PATH_CHALLENGE: u64 = 0x1a;
pub(crate) const PATH_RESPONSE: u64 = 0x1b;

/// A borrowed QUIC path validation frame (RFC 9000 §§19.17–19.18).
///
/// These are structural views only. The driver owns authentication, role
/// and packet-type rules, challenge entropy, padding and address validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathProbe<'a> {
    /// An unpredictable challenge received or supplied by the driver.
    Challenge(&'a [u8; 8]),
    /// The exact eight bytes of the peer's challenge.
    Response(&'a [u8; 8]),
}

impl<'a> PathProbe<'a> {
    /// Length of either canonical frame without packet padding.
    pub const ENCODED_LEN: usize = 9;

    /// Borrows the exact challenge or response bytes.
    pub const fn data(self) -> &'a [u8; 8] {
        match self {
            Self::Challenge(data) | Self::Response(data) => data,
        }
    }

    /// Encodes into the outgoing packet buffer, returning its unwritten suffix.
    /// A short output is unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<&mut [u8], PathProbeEncodeError> {
        let (frame, remaining) = output
            .split_at_mut_checked(Self::ENCODED_LEN)
            .ok_or(PathProbeEncodeError)?;
        frame[0] = match self {
            Self::Challenge(_) => PATH_CHALLENGE as u8,
            Self::Response(_) => PATH_RESPONSE as u8,
        };
        frame[1..].copy_from_slice(self.data());
        Ok(remaining)
    }

    pub(crate) fn decode(kind: u64, bytes: &'a [u8]) -> Result<(Self, &'a [u8]), FrameError> {
        let (data, tail) = bytes.split_first_chunk().ok_or(FrameError::Truncated)?;
        let frame = match kind {
            PATH_CHALLENGE => Self::Challenge(data),
            PATH_RESPONSE => Self::Response(data),
            _ => unreachable!("caller checked path probe frame type"),
        };
        Ok((frame, tail))
    }
}

/// Insufficient output for one complete path probe frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathProbeEncodeError;

impl fmt::Display for PathProbeEncodeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("insufficient output space for QUIC path probe")
    }
}

impl std::error::Error for PathProbeEncodeError {}

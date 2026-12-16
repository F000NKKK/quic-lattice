use core::fmt;

use quic_lattice_model::VarInt;

use crate::{FrameError, V1_MAX_CONNECTION_ID_LEN, frame::field};

pub(crate) const NEW_CONNECTION_ID: u64 = 0x18;
pub(crate) const RETIRE_CONNECTION_ID: u64 = 0x19;

/// A checked NEW_CONNECTION_ID frame (RFC 9000 §19.15).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewConnectionId<'a> {
    sequence: VarInt,
    retire_prior_to: VarInt,
    id: &'a [u8],
    reset_token: &'a [u8; 16],
}

impl fmt::Debug for NewConnectionId<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("NewConnectionId")
            .field("sequence", &self.sequence)
            .field("retire_prior_to", &self.retire_prior_to)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl<'a> NewConnectionId<'a> {
    /// Checks the ID length and retirement bound without copying either field.
    ///
    /// The caller still enforces the active-ID limit, sequence consistency,
    /// packet type and the connection's rules for issuing IDs.
    pub fn new(
        sequence: VarInt,
        retire_prior_to: VarInt,
        id: &'a [u8],
        reset_token: &'a [u8; 16],
    ) -> Result<Self, FrameError> {
        if id.is_empty() || id.len() > V1_MAX_CONNECTION_ID_LEN {
            return Err(FrameError::ConnectionIdLength);
        }
        if retire_prior_to > sequence {
            return Err(FrameError::ConnectionIdRetirementOrder);
        }
        Ok(Self {
            sequence,
            retire_prior_to,
            id,
            reset_token,
        })
    }

    /// The sequence number of the advertised ID.
    pub const fn sequence(self) -> VarInt {
        self.sequence
    }

    /// Any lower sequence numbers must be retired by the peer.
    pub const fn retire_prior_to(self) -> VarInt {
        self.retire_prior_to
    }

    /// Borrows the advertised ID.
    pub const fn connection_id(self) -> &'a [u8] {
        self.id
    }

    /// Borrows the token associated with this ID.
    pub const fn reset_token(self) -> &'a [u8; 16] {
        self.reset_token
    }
}

/// QUIC v1 connection-ID advertisement and retirement (RFC 9000 §§19.15–19.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionIdFrame<'a> {
    /// Advertise a new connection ID.
    New(NewConnectionId<'a>),
    /// Retire the peer's ID with the supplied sequence number.
    Retire(VarInt),
}

impl<'a> ConnectionIdFrame<'a> {
    /// Length of the frame with canonical integer widths.
    pub const fn encoded_len(self) -> usize {
        match self {
            Self::New(frame) => {
                2 + frame.sequence.minimum_width().bytes()
                    + frame.retire_prior_to.minimum_width().bytes()
                    + frame.id.len()
                    + 16
            }
            Self::Retire(sequence) => 1 + sequence.minimum_width().bytes(),
        }
    }

    /// Writes directly into packet storage, returning its untouched suffix.
    /// If there is not enough space, the entire output remains unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<&mut [u8], ConnectionIdEncodeError> {
        let (prefix, tail) = output
            .split_at_mut_checked(self.encoded_len())
            .ok_or(ConnectionIdEncodeError)?;
        let (tag, fields) = prefix.split_first_mut().expect("frame contains a type");
        match self {
            Self::New(frame) => {
                *tag = NEW_CONNECTION_ID as u8;
                let dst = frame
                    .sequence
                    .encode(fields)
                    .expect("checked sequence width");
                let dst = frame
                    .retire_prior_to
                    .encode(dst)
                    .expect("checked retirement width");
                let (len, dst) = dst.split_first_mut().expect("checked ID length field");
                *len = frame.id.len() as u8;
                let (id, reset_token) = dst.split_at_mut(frame.id.len());
                id.copy_from_slice(frame.id);
                reset_token.copy_from_slice(frame.reset_token);
            }
            Self::Retire(sequence) => {
                *tag = RETIRE_CONNECTION_ID as u8;
                sequence.encode(fields).expect("checked sequence width");
            }
        }
        Ok(tail)
    }

    pub(crate) fn decode(kind: u64, bytes: &'a [u8]) -> Result<(Self, &'a [u8]), FrameError> {
        let (sequence, after) = field(bytes)?;
        if kind == RETIRE_CONNECTION_ID {
            return Ok((Self::Retire(sequence), after));
        }
        let (retire_prior_to, after) = field(after)?;
        let (&len, after) = after.split_first().ok_or(FrameError::Truncated)?;
        let len = usize::from(len);
        if len == 0 || len > V1_MAX_CONNECTION_ID_LEN {
            return Err(FrameError::ConnectionIdLength);
        }
        let (id, after) = after.split_at_checked(len).ok_or(FrameError::Truncated)?;
        let (reset_token, tail) = after.split_first_chunk().ok_or(FrameError::Truncated)?;
        let advertised = NewConnectionId::new(sequence, retire_prior_to, id, reset_token)?;
        Ok((Self::New(advertised), tail))
    }
}

/// Insufficient output for one whole connection-ID frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionIdEncodeError;

impl fmt::Display for ConnectionIdEncodeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("insufficient output space for QUIC connection-ID frame")
    }
}

impl std::error::Error for ConnectionIdEncodeError {}

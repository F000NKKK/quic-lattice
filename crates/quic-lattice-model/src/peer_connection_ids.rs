//! Bounded peer-issued destination IDs for non-zero-ID QUIC connections.

use core::fmt;

use crate::VarInt;

/// QUIC v1's limit for a connection ID (RFC 9000 §§5.1, 17.2).
pub const V1_MAX_CONNECTION_ID_LEN: usize = 20;

/// A retained peer-issued destination ID, copied once from authenticated wire storage.
pub struct PeerConnectionId {
    sequence: VarInt,
    len: usize,
    bytes: [u8; V1_MAX_CONNECTION_ID_LEN],
    reset_token: Option<[u8; 16]>,
}

impl PeerConnectionId {
    fn new(sequence: VarInt, id: &[u8], reset_token: Option<[u8; 16]>) -> Self {
        let mut bytes = [0; V1_MAX_CONNECTION_ID_LEN];
        bytes[..id.len()].copy_from_slice(id);
        Self {
            sequence,
            len: id.len(),
            bytes,
            reset_token,
        }
    }

    /// The peer's sequence number for this ID.
    pub const fn sequence(&self) -> VarInt {
        self.sequence
    }

    /// Borrows the ID from connection state, independent of packet storage.
    pub fn connection_id(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// Borrows the reset token, if the peer supplied one.
    pub const fn reset_token(&self) -> Option<&[u8; 16]> {
        self.reset_token.as_ref()
    }
}

struct Entry<P> {
    path: Option<P>,
    id: PeerConnectionId,
}

/// Bounded table for outbound IDs received from one authenticated peer.
///
/// The driver uses its advertised active limit as `N` and supplies stable
/// identities for local/remote address pairs. It owns packet and role
/// validation, retirement acknowledgements and retries, and any retired-ID
/// history. This table doesn't index incoming packets, send frames, or process
/// stateless resets.
pub struct PeerConnectionIds<P, const N: usize> {
    entries: [Option<Entry<P>>; N],
    retire_prior_to: VarInt,
}

impl<P: Copy + Eq, const N: usize> PeerConnectionIds<P, N> {
    /// Registers the initial nonempty peer ID as sequence zero on its path.
    /// A zero-length-ID connection does not use this table. The advertised
    /// active ID capacity must be at least two (RFC 9000 §18.2).
    pub fn new(
        path: P,
        initial: &[u8],
        reset_token: Option<&[u8; 16]>,
    ) -> Result<Self, PeerConnectionIdError> {
        check_length(initial)?;
        if N < 2 {
            return Err(PeerConnectionIdError::Limit);
        }
        let mut entries = [const { None }; N];
        entries[0] = Some(Entry {
            path: Some(path),
            id: PeerConnectionId::new(VarInt::ZERO, initial, reset_token.copied()),
        });
        Ok(Self {
            entries,
            retire_prior_to: VarInt::ZERO,
        })
    }

    /// Returns the path's assigned ID or binds the lowest unused sequence.
    /// An ID already used on a different path cannot be selected here.
    pub fn bind(&mut self, path: P) -> Option<&PeerConnectionId> {
        let index = self
            .entries
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|entry| entry.path == Some(path)))
            .or_else(|| {
                self.entries
                    .iter()
                    .enumerate()
                    .filter_map(|(index, slot)| {
                        let entry = slot.as_ref()?;
                        entry.path.is_none().then_some((entry.id.sequence, index))
                    })
                    .min()
                    .map(|(_, index)| index)
            })?;
        let entry = self.entries[index].as_mut()?;
        entry.path = Some(path);
        Some(&entry.id)
    }

    /// Applies a packet-verified NEW_CONNECTION_ID advertisement.
    ///
    /// Reports each required RETIRE_CONNECTION_ID sequence in the supplied
    /// output prefix. Space must be backed by the driver's durable retirement
    /// queue. Capacity and consistency are checked before changing bindings or
    /// writing any notices. A late advertisement below the retirement
    /// watermark emits a notice but never restores an old ID.
    pub fn receive(
        &mut self,
        sequence: VarInt,
        retire_prior_to: VarInt,
        id: &[u8],
        reset_token: &[u8; 16],
        retired: &mut [VarInt],
    ) -> Result<usize, PeerConnectionIdError> {
        check_length(id)?;
        if retire_prior_to > sequence {
            return Err(PeerConnectionIdError::RetirementOrder);
        }
        if sequence < self.retire_prior_to {
            *retired
                .first_mut()
                .ok_or(PeerConnectionIdError::RetireOutput)? = sequence;
            return Ok(1);
        }

        let watermark = self.retire_prior_to.max(retire_prior_to);
        let mut existing = None;
        let mut live = 0;
        let mut retired_count = 0;
        for (index, slot) in self.entries.iter().enumerate() {
            let Some(entry) = slot else { continue };
            if entry.id.sequence == sequence {
                if entry.id.connection_id() != id
                    || entry
                        .id
                        .reset_token()
                        .is_some_and(|token| token != reset_token)
                {
                    return Err(PeerConnectionIdError::Conflict);
                }
                existing = Some(index);
            } else if entry.id.connection_id() == id || entry.id.reset_token() == Some(reset_token)
            {
                return Err(PeerConnectionIdError::Conflict);
            }
            if entry.id.sequence < watermark {
                retired_count += 1;
            } else {
                live += 1;
            }
        }
        if existing.is_none() && live == N {
            return Err(PeerConnectionIdError::Limit);
        }
        if retired.len() < retired_count {
            return Err(PeerConnectionIdError::RetireOutput);
        }

        let mut notices = retired.iter_mut().take(retired_count);
        for slot in &mut self.entries {
            if let Some(entry) = slot
                && entry.id.sequence < watermark
            {
                *notices.next().expect("retirement count preflighted") = entry.id.sequence;
                *slot = None;
            }
        }
        self.retire_prior_to = watermark;
        if let Some(index) = existing {
            // The matching sequence is never below the accepted watermark.
            let token = &mut self.entries[index]
                .as_mut()
                .expect("live matching ID")
                .id
                .reset_token;
            if token.is_none() {
                *token = Some(*reset_token);
            }
        } else {
            let slot = self
                .entries
                .iter_mut()
                .find(|slot| slot.is_none())
                .expect("capacity preflighted");
            *slot = Some(Entry {
                path: None,
                id: PeerConnectionId::new(sequence, id, Some(*reset_token)),
            });
        }
        Ok(retired_count)
    }
}

fn check_length(id: &[u8]) -> Result<(), PeerConnectionIdError> {
    if id.is_empty() || id.len() > V1_MAX_CONNECTION_ID_LEN {
        Err(PeerConnectionIdError::InvalidLength)
    } else {
        Ok(())
    }
}

/// A peer connection-ID update could not be applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerConnectionIdError {
    /// A nonempty v1 connection ID must contain at most 20 bytes.
    InvalidLength,
    /// The retirement watermark exceeds the sequence in the advertisement.
    RetirementOrder,
    /// An ID, sequence, or reset token disagrees with a retained advertisement.
    Conflict,
    /// The active-ID count cannot be admitted within the table's capacity.
    Limit,
    /// The caller has not provided enough room to preserve retirement notices.
    RetireOutput,
}

impl fmt::Display for PeerConnectionIdError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::InvalidLength => "invalid peer QUIC connection ID length",
            Self::RetirementOrder => "QUIC Retire Prior To exceeds sequence",
            Self::Conflict => "conflicting peer QUIC connection ID advertisement",
            Self::Limit => "active peer QUIC connection ID limit",
            Self::RetireOutput => "insufficient output for QUIC connection ID retirement",
        })
    }
}

impl std::error::Error for PeerConnectionIdError {}

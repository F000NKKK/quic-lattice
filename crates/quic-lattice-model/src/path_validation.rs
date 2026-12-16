//! Bounded correlation of sent QUIC challenges with authenticated responses.

use core::{fmt, time::Duration};

use crate::V1_MIN_DATAGRAM_BYTES;

/// Evidence associated with the path on which a challenge was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathProof<P> {
    /// The driver-supplied path identity recorded on transmission.
    pub path: P,
    /// The matching challenge was sent in a datagram of at least 1200 bytes.
    /// A false value does not revoke earlier MTU evidence.
    pub minimum_mtu: bool,
}

#[derive(Clone, Copy)]
struct Pending<P> {
    path: P,
    data: [u8; 8],
    minimum_mtu: bool,
    expires_at: Duration,
}

/// Pending path challenges for one authenticated connection (RFC 9000 §8.2).
///
/// Driver path identities must stay unique while referenced here. The driver
/// generates fresh unpredictable bytes for every challenge (including probes
/// after loss), controls timers and sends, and applies the returned proof to
/// the path originally challenged. This table does not move a connection,
/// generate challenges, interpret packet contents, or prove address ownership.
pub struct PathChallenges<P, const N: usize> {
    pending: [Option<Pending<P>>; N],
}

impl<P: Copy + Eq, const N: usize> PathChallenges<P, N> {
    /// Starts with no outstanding challenges and fixed capacity `N`.
    pub const fn new() -> Self {
        Self { pending: [None; N] }
    }

    /// Reserves one unique live token before sending the datagram. Expired
    /// entries are reusable; a full table does not evict live entries.
    ///
    /// The driver supplies the exact final UDP payload length and a deadline
    /// in its monotonic epoch. Commit after confirmed socket admission;
    /// dropping the reservation does not register an unsent challenge.
    pub fn reserve(
        &mut self,
        path: P,
        data: [u8; 8],
        udp_payload_len: usize,
        now: Duration,
        expires_at: Duration,
    ) -> Result<PathChallengeReservation<'_, P>, PathChallengeError> {
        if expires_at <= now {
            return Err(PathChallengeError::Expired);
        }
        let mut free = None;
        for slot in &mut self.pending {
            match slot {
                Some(entry) if entry.expires_at > now => {
                    if entry.data == data {
                        return Err(PathChallengeError::Duplicate);
                    }
                }
                empty => {
                    *empty = None;
                    if free.is_none() {
                        free = Some(empty);
                    }
                }
            }
        }
        Ok(PathChallengeReservation {
            slot: free.ok_or(PathChallengeError::Capacity)?,
            entry: Pending {
                path,
                data,
                minimum_mtu: udp_payload_len >= V1_MIN_DATAGRAM_BYTES,
                expires_at,
            },
        })
    }

    /// Consumes the matching unexpired token from an authenticated response.
    ///
    /// The response can arrive on another path; it proves only the recorded
    /// path, never the path on which it arrived. A packet ACK is not a
    /// substitute. At the exact deadline the token no longer yields proof.
    pub fn accept_authenticated_response(
        &mut self,
        data: &[u8; 8],
        now: Duration,
    ) -> Option<PathProof<P>> {
        let slot = self
            .pending
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|entry| &entry.data == data))?;
        let entry = slot.take()?;
        (now < entry.expires_at).then_some(PathProof {
            path: entry.path,
            minimum_mtu: entry.minimum_mtu,
        })
    }

    /// Forgets all challenges for a path the driver has abandoned.
    pub fn abandon_path(&mut self, path: P) {
        for slot in &mut self.pending {
            if slot.as_ref().is_some_and(|entry| entry.path == path) {
                *slot = None;
            }
        }
    }
}

impl<P: Copy + Eq, const N: usize> Default for PathChallenges<P, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// A token whose datagram has not yet been accepted by the socket.
#[must_use = "register a challenge only after confirmed datagram admission"]
pub struct PathChallengeReservation<'a, P> {
    slot: &'a mut Option<Pending<P>>,
    entry: Pending<P>,
}

impl<P> PathChallengeReservation<'_, P> {
    /// Registers the token after the socket accepted the reserved datagram.
    pub fn commit(self) {
        *self.slot = Some(self.entry);
    }
}

/// A challenge could not be reserved for transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathChallengeError {
    /// The supplied deadline has already been reached.
    Expired,
    /// The same token is pending, possibly on a different path.
    Duplicate,
    /// The table is full of live challenges.
    Capacity,
}

impl fmt::Display for PathChallengeError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Expired => "QUIC path challenge deadline has passed",
            Self::Duplicate => "QUIC path challenge token is already pending",
            Self::Capacity => "QUIC path challenge table is full",
        })
    }
}

impl std::error::Error for PathChallengeError {}

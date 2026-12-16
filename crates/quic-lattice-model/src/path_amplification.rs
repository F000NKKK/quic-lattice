//! Per-path QUIC anti-amplification accounting.

/// An allowance for one local/peer address pair before address validation.
///
/// The driver creates a fresh allowance for each unvalidated path. It must
/// attribute incoming datagrams to that path and to exactly one connection,
/// and separately prove address validation. This model never validates an
/// address, selects a socket, or replaces congestion-control admission.
#[derive(Debug)]
pub struct PathAmplification {
    remaining: Option<u64>,
}

impl PathAmplification {
    /// Starts with no send allowance on a new, unvalidated path.
    pub const fn unvalidated() -> Self {
        Self { remaining: Some(0) }
    }

    /// The remaining UDP payload allowance, or no limit once validated.
    pub const fn remaining(&self) -> Option<u64> {
        self.remaining
    }

    /// Credits a received datagram's UDP payload once, not once per coalesced
    /// QUIC packet. The caller must know the length and unique attribution
    /// even if individual packets are subsequently discarded (RFC 9000 §8.1).
    pub fn receive_attributed(&mut self, udp_payload_bytes: u64) {
        if let Some(remaining) = &mut self.remaining {
            *remaining = remaining.saturating_add(udp_payload_bytes.saturating_mul(3));
        }
    }

    /// Removes this path's limit after the driver's address validation.
    /// This does not affect the budget of another path.
    pub fn validate_address(&mut self) {
        self.remaining = None;
    }

    /// Preflights the complete outgoing UDP payload, including any padding,
    /// repeated data, or control-only packets.
    ///
    /// Holds exclusive access so pending sends cannot spend the same credit.
    /// Commit only when output is confirmed, and abandon only when the caller
    /// knows that the datagram did not reach the socket.
    pub fn reserve(&mut self, udp_payload_bytes: u64) -> Option<PathDatagramReservation<'_>> {
        let next = match self.remaining {
            Some(remaining) => Some(remaining.checked_sub(udp_payload_bytes)?),
            None => None,
        };
        Some(PathDatagramReservation {
            remaining: &mut self.remaining,
            next,
        })
    }
}

/// Reservation for one entire datagram's anti-amplification allowance.
#[must_use = "commit after confirmed admission, or abandon an unsent datagram"]
pub struct PathDatagramReservation<'a> {
    remaining: &'a mut Option<u64>,
    next: Option<u64>,
}

impl PathDatagramReservation<'_> {
    /// Records that the socket accepted the reserved datagram in full.
    pub fn commit(self) {
        *self.remaining = self.next;
    }
}

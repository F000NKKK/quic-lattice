use core::time::Duration;

/// Connection inactivity projected onto a driver-owned monotonic clock.
///
/// This tracks only RFC 9000 §10.1 timer activity. Authentication, UDP
/// admission, timer scheduling, and silently retiring the connection at
/// expiry remain the driver's responsibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionIdle {
    anchor: Duration,
    sent_since_receive: bool,
}

impl ConnectionIdle {
    /// Begins tracking an open connection at `now` in the driver's epoch.
    /// All later events must be supplied in monotonic order in that epoch.
    pub const fn new(now: Duration) -> Self {
        Self {
            anchor: now,
            sent_since_receive: false,
        }
    }

    /// Records a peer packet only after it has been admitted and processed.
    /// A valid ACK-only peer packet also restarts the timer.
    pub fn peer_packet_processed(&mut self, now: Duration) {
        self.anchor = now;
        self.sent_since_receive = false;
    }

    /// Records a packet only after successful UDP admission.
    /// Only the first ack-eliciting send after a receive can restart the
    /// timer; an ACK-only send, a failed write or a second probe cannot.
    pub fn packet_sent(&mut self, now: Duration, ack_eliciting: bool) {
        if ack_eliciting && !self.sent_since_receive {
            self.anchor = now;
            self.sent_since_receive = true;
        }
    }

    /// Returns the absolute deadline, or `None` if both offers are zero.
    ///
    /// Take the smaller nonzero `max_idle_timeout` offer, then raise it to
    /// at least three current PTO intervals. Until the peer's parameters
    /// are available, supply zero for its offer. Re-evaluating the limit
    /// after a PTO or parameter change does not restart the timer.
    /// Overflow saturates at the last representable instant, never at zero.
    pub fn deadline(
        &self,
        local_offer: Duration,
        peer_offer: Duration,
        current_pto: Duration,
    ) -> Option<Duration> {
        let negotiated = if local_offer.is_zero() {
            peer_offer
        } else if peer_offer.is_zero() {
            local_offer
        } else {
            local_offer.min(peer_offer)
        };
        if negotiated.is_zero() {
            return None;
        }
        let limit = negotiated.max(current_pto.saturating_mul(3));
        Some(self.anchor.saturating_add(limit))
    }
}

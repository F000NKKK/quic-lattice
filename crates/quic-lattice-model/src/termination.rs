use core::time::Duration;

/// Connection termination state in a driver-supplied monotonic epoch.
///
/// This only models state and deadlines (RFC 9000 §10.2), not socket I/O.
/// Callers still authenticate packets, limit close retransmissions and
/// enforce path validation and anti-amplification before sending.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectionTermination {
    /// Ordinary connection processing is allowed.
    #[default]
    Open,
    /// Local close was admitted; only close responses are allowed.
    Closing {
        /// Earliest time to release the connection's routing state.
        until: Duration,
    },
    /// Peer close arrived; nothing may be sent.
    Draining {
        /// Earliest time to release the connection's routing state.
        until: Duration,
    },
    /// Routing state may be removed; no future events reopen it.
    Closed,
}

impl ConnectionTermination {
    /// Refreshes the terminal state at a monotonic time.
    pub fn advance(&mut self, now: Duration) {
        if self.deadline().is_some_and(|until| now >= until) {
            *self = Self::Closed;
        }
    }

    /// Silently retires an open connection at its current idle deadline
    /// (RFC 9000 §10.1). Re-evaluate the idle timer before calling: an older
    /// scheduled wake must not override fresh application activity.
    /// Closing and draining retain their separate deadlines.
    pub fn expire_idle(&mut self, now: Duration, idle_deadline: Option<Duration>) -> bool {
        if *self == Self::Open && idle_deadline.is_some_and(|deadline| now >= deadline) {
            *self = Self::Closed;
            true
        } else {
            false
        }
    }

    /// Retention deadline for closing or draining state.
    pub const fn deadline(self) -> Option<Duration> {
        match self {
            Self::Closing { until } | Self::Draining { until } => Some(until),
            _ => None,
        }
    }

    /// Records a successfully admitted local close. A failed send must not
    /// call this method. Repeated closes do not extend the deadline.
    pub fn local_close_sent(&mut self, now: Duration, pto: Duration) {
        self.advance(now);
        if *self == Self::Open {
            *self = Self::Closing {
                until: retention(now, pto),
            };
        }
    }

    /// Records an authenticated close from the peer. On the first transition
    /// to draining keep at least three supplied PTO periods, without
    /// shortening any preceding closing deadline.
    pub fn peer_close_received(&mut self, now: Duration, pto: Duration) {
        self.advance(now);
        match *self {
            Self::Open => {
                *self = Self::Draining {
                    until: retention(now, pto),
                }
            }
            Self::Closing { until } => {
                *self = Self::Draining {
                    until: until.max(retention(now, pto)),
                }
            }
            Self::Draining { .. } | Self::Closed => {}
        }
    }

    /// Whether ordinary frame delivery, stream creation and writes are allowed.
    pub const fn allows_application(self) -> bool {
        matches!(self, Self::Open)
    }
}

fn retention(now: Duration, pto: Duration) -> Duration {
    now.saturating_add(pto.saturating_mul(3))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    #[test]
    fn closing_transitions_to_draining_and_repeats_never_extend_it() {
        let mut state = ConnectionTermination::default();
        assert!(state.allows_application());
        state.local_close_sent(at(1), at(10));
        assert_eq!(state, ConnectionTermination::Closing { until: at(31) });
        state.local_close_sent(at(20), at(10));
        assert_eq!(state.deadline(), Some(at(31)));
        state.peer_close_received(at(21), at(10));
        assert_eq!(state, ConnectionTermination::Draining { until: at(51) });
        state.peer_close_received(at(40), at(10));
        assert_eq!(state.deadline(), Some(at(51)));
        assert!(!state.allows_application());
        state.advance(at(51));
        state.peer_close_received(at(52), at(10));
        assert_eq!(state, ConnectionTermination::Closed);
    }

    #[test]
    fn peer_first_is_silent_and_duration_arithmetic_saturates() {
        let mut state = ConnectionTermination::default();
        state.peer_close_received(at(21), Duration::MAX);
        state.local_close_sent(at(22), at(5));
        assert_eq!(
            state,
            ConnectionTermination::Draining {
                until: Duration::MAX
            }
        );
        assert!(!state.allows_application());
    }
}

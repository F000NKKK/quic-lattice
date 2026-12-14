use core::fmt;
use std::collections::HashMap;

use crate::{StreamId, VarInt, stream_offsets};

/// Failure registering an outgoing stream or admitting its STREAM data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionSendError {
    /// Stream already has an outgoing direction registered.
    DuplicateStream,
    /// Stream metadata capacity or its allocation limit was reached.
    Capacity,
    /// The caller has not registered this outgoing direction.
    UnknownStream,
    /// Offset plus payload length cannot be represented.
    Range,
    /// This frame would exceed the peer's stream-level credit.
    StreamCredit,
    /// This frame would exceed the peer's connection-level credit.
    ConnectionCredit,
}

impl fmt::Display for ConnectionSendError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::DuplicateStream => "QUIC send stream is already registered",
            Self::Capacity => "QUIC send stream metadata capacity exhausted",
            Self::UnknownStream => "QUIC send stream is not registered",
            Self::Range => "QUIC send stream exceeds the 62-bit byte bound",
            Self::StreamCredit => "QUIC send stream exceeds peer MAX_STREAM_DATA",
            Self::ConnectionCredit => "QUIC connection exceeds peer MAX_DATA",
        })
    }
}

impl std::error::Error for ConnectionSendError {}

struct Credit {
    limit: VarInt,
    highest: VarInt,
}

/// Outbound STREAM byte accounting under peer flow-control limits.
///
/// Only increases to peer limits are applied. Retransmissions at already
/// committed offsets do not charge again, and sparse sends charge the gaps.
/// The caller handles stream initiation (MAX_STREAMS), FIN/RESET state,
/// immutable retransmission bytes, packet assembly and congestion control.
pub struct ConnectionSend {
    streams: HashMap<StreamId, Credit>,
    capacity: usize,
    limit: VarInt,
    used: VarInt,
}

impl ConnectionSend {
    /// Starts with the peer's initial MAX_DATA and a local metadata cap.
    pub fn new(limit: VarInt, capacity: usize) -> Self {
        Self {
            streams: HashMap::new(),
            capacity,
            limit,
            used: VarInt::ZERO,
        }
    }

    /// The cumulative peer credit for the connection.
    pub const fn limit(&self) -> VarInt {
        self.limit
    }

    /// Sum of the highest committed stream end offsets.
    pub const fn used(&self) -> VarInt {
        self.used
    }

    /// The highest committed end offset for a registered stream.
    pub fn highest(&self, id: StreamId) -> Option<VarInt> {
        self.streams.get(&id).map(|stream| stream.highest)
    }

    /// Registers a stream whose outgoing direction the caller has validated.
    pub fn register(&mut self, id: StreamId, limit: VarInt) -> Result<(), ConnectionSendError> {
        if self.streams.contains_key(&id) {
            return Err(ConnectionSendError::DuplicateStream);
        }
        if self.streams.len() == self.capacity || self.streams.try_reserve(1).is_err() {
            return Err(ConnectionSendError::Capacity);
        }
        self.streams.insert(
            id,
            Credit {
                limit,
                highest: VarInt::ZERO,
            },
        );
        Ok(())
    }

    /// Applies a packet-verified MAX_DATA update, ignoring reordered smaller values.
    pub fn increase_limit(&mut self, limit: VarInt) {
        self.limit = self.limit.max(limit);
    }

    /// Applies a packet-verified MAX_STREAM_DATA update to a registered stream.
    pub fn increase_stream_limit(
        &mut self,
        id: StreamId,
        limit: VarInt,
    ) -> Result<(), ConnectionSendError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(ConnectionSendError::UnknownStream)?;
        stream.limit = stream.limit.max(limit);
        Ok(())
    }

    /// Preflights one STREAM frame without modifying accounting.
    ///
    /// Holds exclusive access until the caller commits after successful
    /// output or drops the reservation on a failed or abandoned send. This
    /// reservation covers a single frame, not an entire multi-frame packet.
    pub fn reserve(
        &mut self,
        id: StreamId,
        offset: VarInt,
        len: usize,
    ) -> Result<SendReservation<'_>, ConnectionSendError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(ConnectionSendError::UnknownStream)?;
        let end = stream_offsets::end(offset, len).ok_or(ConnectionSendError::Range)?;
        if end > stream.limit {
            return Err(ConnectionSendError::StreamCredit);
        }
        let (next, charged) = stream_offsets::charge(self.used, self.limit, stream.highest, end)
            .ok_or(ConnectionSendError::ConnectionCredit)?;
        let next_highest = stream.highest.max(end);
        Ok(SendReservation {
            highest: &mut stream.highest,
            used: &mut self.used,
            next_highest,
            next,
            charged,
        })
    }
}

/// A checked reservation for one outgoing STREAM frame.
#[must_use = "commit only after sending; abandoning the reservation does not spend credit"]
pub struct SendReservation<'a> {
    highest: &'a mut VarInt,
    used: &'a mut VarInt,
    next_highest: VarInt,
    next: VarInt,
    charged: u64,
}

impl SendReservation<'_> {
    /// Commits the successful send and returns the newly charged byte count.
    pub fn commit(self) -> u64 {
        *self.highest = self.next_highest;
        *self.used = self.next;
        self.charged
    }
}

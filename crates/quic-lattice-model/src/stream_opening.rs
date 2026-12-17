use core::fmt;

use crate::{Direction, EndpointRole, MAX_STREAM_COUNT, StreamId, VarInt};

/// Failure checking a QUIC cumulative stream limit or stream ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamOpeningError {
    /// The advertised count exceeds 2^60.
    CountRange,
    /// The stream has a different initiator or direction.
    WrongClass,
    /// The stream ordinal is not covered by the advertised limit.
    StreamLimit,
}

impl fmt::Display for StreamOpeningError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::CountRange => "QUIC stream count exceeds 2^60",
            Self::WrongClass => "QUIC stream does not belong to this initiator and direction",
            Self::StreamLimit => "QUIC stream exceeds the advertised stream count",
        })
    }
}

impl std::error::Error for StreamOpeningError {}

/// Allocation-free cumulative QUIC stream accounting for one initiator and direction.
///
/// A connection can keep an independent counter for each of its four classes.
/// A locally initiated class uses peer limits and allocates with [Self::open_next].
/// A peer-initiated class validates received IDs against locally advertised limits
/// with [Self::observe]. This tracks opening, not live streams or frame legality.
/// Closing or retiring a stream must not give its ID back to this counter.
pub struct StreamOpening {
    initiator: EndpointRole,
    direction: Direction,
    limit: VarInt,
    opened: VarInt,
}

impl StreamOpening {
    /// Creates a counter with the initial advertised limit.
    pub fn new(
        initiator: EndpointRole,
        direction: Direction,
        limit: VarInt,
    ) -> Result<Self, StreamOpeningError> {
        if limit.get() > MAX_STREAM_COUNT {
            return Err(StreamOpeningError::CountRange);
        }
        Ok(Self {
            initiator,
            direction,
            limit,
            opened: VarInt::ZERO,
        })
    }

    /// The cumulative advertised limit.
    pub const fn limit(&self) -> VarInt {
        self.limit
    }

    /// The number of streams opened, including implicit lower IDs and closed streams.
    pub const fn opened_count(&self) -> VarInt {
        self.opened
    }

    /// Updates the initial or advertised credit; a reordered lower value has no effect.
    pub fn increase_limit(&mut self, limit: VarInt) -> Result<(), StreamOpeningError> {
        if limit.get() > MAX_STREAM_COUNT {
            return Err(StreamOpeningError::CountRange);
        }
        self.limit = self.limit.max(limit);
        Ok(())
    }

    /// Allocates the next local ID without reusing any lower ordinal.
    pub fn open_next(&mut self) -> Result<StreamId, StreamOpeningError> {
        if self.opened >= self.limit {
            return Err(StreamOpeningError::StreamLimit);
        }
        let id = StreamId::from_parts(self.opened.get(), self.initiator, self.direction)
            .expect("credit guarantees the ordinal is below 2^60");
        self.opened = VarInt::new(self.opened.get() + 1).expect("count fits in 62 bits");
        Ok(id)
    }

    /// Observes an ID from a verified frame the caller has accepted as opening a stream.
    ///
    /// A higher ordinal implicitly opens lower IDs of the same class. Returns
    /// true if the high watermark grew, false if it was already covered.
    /// No state is changed when a different class or excessive ID is rejected.
    pub fn observe(&mut self, id: StreamId) -> Result<bool, StreamOpeningError> {
        let count = self.checked_observation(id)?;
        Ok(self.record_observation(count))
    }

    pub(crate) fn checked_observation(&self, id: StreamId) -> Result<VarInt, StreamOpeningError> {
        if id.initiator() != self.initiator || id.direction() != self.direction {
            return Err(StreamOpeningError::WrongClass);
        }
        let count = VarInt::new(id.ordinal() + 1).expect("count fits in 62 bits");
        if count > self.limit {
            return Err(StreamOpeningError::StreamLimit);
        }
        Ok(count)
    }

    pub(crate) fn record_observation(&mut self, count: VarInt) -> bool {
        if count <= self.opened {
            return false;
        }
        self.opened = count;
        true
    }
}

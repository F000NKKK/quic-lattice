use crate::{Direction, EndpointRole, StreamId, VarInt};

/// Initial flow-control credit advertised in QUIC v1 transport parameters.
///
/// Absent fields default to zero. The sender reads these limits from the
/// peer's perspective: "local" means streams initiated by the advertiser.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialCredit {
    /// Initial cumulative connection byte credit.
    pub max_data: VarInt,
    /// Stream byte credit for bidirectional streams initiated by the advertiser.
    pub bidi_local: VarInt,
    /// Stream byte credit for bidirectional streams initiated by its peer.
    pub bidi_remote: VarInt,
    /// Stream byte credit for unidirectional streams initiated by its peer.
    pub uni: VarInt,
    /// Cumulative bidirectional stream opening credit.
    pub streams_bidi: VarInt,
    /// Cumulative unidirectional stream opening credit.
    pub streams_uni: VarInt,
}

impl Default for InitialCredit {
    fn default() -> Self {
        Self {
            max_data: VarInt::ZERO,
            bidi_local: VarInt::ZERO,
            bidi_remote: VarInt::ZERO,
            uni: VarInt::ZERO,
            streams_bidi: VarInt::ZERO,
            streams_uni: VarInt::ZERO,
        }
    }
}

impl InitialCredit {
    /// The initial number of locally initiated streams the peer permits.
    pub const fn opening_limit(self, direction: Direction) -> VarInt {
        match direction {
            Direction::Bidirectional => self.streams_bidi,
            Direction::Unidirectional => self.streams_uni,
        }
    }

    /// The outgoing byte limit given the role of the advertising peer.
    /// No local send direction exists on peer-initiated unidirectional streams.
    pub fn send_limit(self, id: StreamId, peer: EndpointRole) -> Option<VarInt> {
        match (id.direction(), id.initiator() == peer) {
            (Direction::Bidirectional, true) => Some(self.bidi_local),
            (Direction::Bidirectional, false) => Some(self.bidi_remote),
            (Direction::Unidirectional, false) => Some(self.uni),
            (Direction::Unidirectional, true) => None,
        }
    }
}

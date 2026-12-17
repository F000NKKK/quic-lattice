//! Checked model values for QUIC version 1 (RFC 9000).
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Minimum UDP payload size for a QUIC v1 datagram that must validate its path.
pub const V1_MIN_DATAGRAM_BYTES: usize = 1200;

mod connection_idle;
pub use connection_idle::ConnectionIdle;
mod connection_receive;
pub use connection_receive::{
    BufferedConnectionReceive, ConnectionReceive, ConnectionReceiveError,
    PeerReceiveRegistrationError,
};
mod connection_send;
pub use connection_send::{ConnectionSend, ConnectionSendError, SendReservation};
mod crypto_retained;
pub use crypto_retained::RetainedCrypto;
mod initial_credit;
pub use initial_credit::InitialCredit;
mod ack_history;
mod stream_offsets;
mod stream_opening;
pub use ack_history::{AckAdmission, AckHistory, AckRange};
pub use stream_opening::{StreamOpening, StreamOpeningError};
mod stream_receive;
pub use stream_receive::{BufferedStreamReceive, StreamRead, StreamReceive, StreamReceiveError};
mod receive_window;
pub use receive_window::{
    BufferedReceiveWindow, ContiguousReceiveStorage, ReceiveWindow, ReceiveWindowError,
    ReceiveWindowStorage,
};
mod local_connection_ids;
pub use local_connection_ids::{LocalConnectionIdError, LocalConnectionIds};
mod peer_connection_ids;
pub use peer_connection_ids::{
    PeerConnectionId, PeerConnectionIdError, PeerConnectionIds, V1_MAX_CONNECTION_ID_LEN,
};
mod packet_number;
pub use packet_number::{PacketNumber, PacketNumberError, PacketNumberWidth, PacketNumbers};
mod loss_threshold;
pub use loss_threshold::{LossAssessment, LossThresholds};
mod sent_packets;
pub use sent_packets::{
    AckEvidence, ApplyAckError, RecordSendError, SentPacket, SentPacketReservation, SentPackets,
};
mod ack_timing;
mod rtt;
pub use ack_timing::AckTiming;
pub use rtt::{AckDelayPolicy, RttEstimator, RttSample};
mod termination;
pub use termination::ConnectionTermination;
mod path_amplification;
pub use path_amplification::{PathAmplification, PathDatagramReservation};
mod path_validation;
pub use path_validation::{
    PathChallengeError, PathChallengeReservation, PathChallenges, PathProof,
};
mod path_selection;
pub use path_selection::{PathSelection, PathSwitch};
mod path_recovery;
pub use path_recovery::{AckEvent, AckRecovery, PathRecovery};
mod recovery_timer;
pub use recovery_timer::{
    PacketNumberSpace, ProbeBackoff, ProbePhase, RecoveryAction, RecoveryDeadline, RecoveryTimers,
    SpaceTimers,
};
mod varint;
pub use varint::{VarInt, VarIntError, VarIntWidth};

/// Which endpoint opened a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointRole {
    /// The client opened the stream.
    Client,
    /// The server opened the stream.
    Server,
}

/// Data direction of a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Either peer can send.
    Bidirectional,
    /// Only the opening peer can send.
    Unidirectional,
}

/// Maximum cumulative stream count for any initiator and direction.
pub const MAX_STREAM_COUNT: u64 = (VarInt::MAX >> 2) + 1;

/// An RFC 9000 stream identifier, scoped to a single connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StreamId(VarInt);

impl StreamId {
    /// Validates the unsigned 62-bit stream identifier.
    pub const fn new(value: u64) -> Option<Self> {
        match VarInt::new(value) {
            Some(number) => Some(Self(number)),
            None => None,
        }
    }

    /// Converts an already-checked QUIC integer into a stream identifier.
    pub const fn from_varint(value: VarInt) -> Self {
        Self(value)
    }

    /// Constructs an identifier from its 60-bit ordinal and two class bits.
    /// Allocation, ordering and uniqueness are the engine's responsibility.
    pub const fn from_parts(
        ordinal: u64,
        initiator: EndpointRole,
        direction: Direction,
    ) -> Option<Self> {
        if ordinal >= MAX_STREAM_COUNT {
            return None;
        }
        let role = match initiator {
            EndpointRole::Client => 0,
            EndpointRole::Server => 1,
        };
        let direction = match direction {
            Direction::Bidirectional => 0,
            Direction::Unidirectional => 2,
        };
        Self::new((ordinal << 2) | role | direction)
    }

    /// Returns the full identifier, including the class bits.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
    /// Returns the ordinal in this class.
    pub const fn ordinal(self) -> u64 {
        self.0.get() >> 2
    }
    /// Returns the stream initiator.
    pub const fn initiator(self) -> EndpointRole {
        if self.0.get() & 1 == 0 {
            EndpointRole::Client
        } else {
            EndpointRole::Server
        }
    }
    /// Returns the stream direction.
    pub const fn direction(self) -> Direction {
        if self.0.get() & 2 == 0 {
            Direction::Bidirectional
        } else {
            Direction::Unidirectional
        }
    }
}

/// A checked application-defined error code, not a transport error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ApplicationErrorCode(VarInt);

impl ApplicationErrorCode {
    /// Validates an unsigned 62-bit code.
    pub const fn new(value: u64) -> Option<Self> {
        match VarInt::new(value) {
            Some(number) => Some(Self(number)),
            None => None,
        }
    }
    /// Returns the code as carried on the wire.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl From<VarInt> for StreamId {
    fn from(value: VarInt) -> Self {
        Self(value)
    }
}

impl From<StreamId> for VarInt {
    fn from(value: StreamId) -> Self {
        value.0
    }
}

impl From<VarInt> for ApplicationErrorCode {
    fn from(value: VarInt) -> Self {
        Self(value)
    }
}

impl From<ApplicationErrorCode> for VarInt {
    fn from(value: ApplicationErrorCode) -> Self {
        value.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stream_classes_round_trip_at_first_last_and_middle_ordinals() {
        for ordinal in [0, 1, 57, (1 << 60) - 1] {
            for (bits, role, direction) in [
                (0, EndpointRole::Client, Direction::Bidirectional),
                (1, EndpointRole::Server, Direction::Bidirectional),
                (2, EndpointRole::Client, Direction::Unidirectional),
                (3, EndpointRole::Server, Direction::Unidirectional),
            ] {
                let id = StreamId::from_parts(ordinal, role, direction).unwrap();
                assert_eq!(id.get(), (ordinal << 2) | bits);
                assert_eq!(id.ordinal(), ordinal);
                assert_eq!(id.initiator(), role);
                assert_eq!(id.direction(), direction);
                assert_eq!(StreamId::new(id.get()), Some(id));
            }
        }
        assert!(
            StreamId::from_parts(1 << 60, EndpointRole::Client, Direction::Bidirectional).is_none()
        );
        assert!(StreamId::new(1 << 62).is_none());
    }
    #[test]
    fn application_error_codes_do_not_saturate_or_wrap() {
        for code in [0, 42, VarInt::MAX] {
            assert_eq!(ApplicationErrorCode::new(code).unwrap().get(), code);
        }
        assert!(ApplicationErrorCode::new(VarInt::MAX + 1).is_none());
        assert!(ApplicationErrorCode::new(u64::MAX).is_none());
    }
}

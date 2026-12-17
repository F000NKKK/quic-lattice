use core::fmt;
use std::collections::HashMap;

use crate::{
    ApplicationErrorCode, BufferedStreamReceive, EndpointRole, InitialCredit, ReceiveWindowStorage,
    StreamId, StreamOpening, StreamOpeningError, StreamRead, StreamReceiveError, VarInt,
};

/// Failure registering a receive direction or admitting its STREAM data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionReceiveError {
    /// This stream was already registered.
    DuplicateStream,
    /// Stream storage is too small for a receive window and its bitmap.
    InvalidStorage,
    /// The local metadata bound or its storage allocation limit was reached.
    Capacity,
    /// The application has not registered this valid incoming stream.
    UnknownStream,
    /// This frame would exceed the connection's advertised MAX_DATA.
    FlowControl,
    /// The individual stream refused the frame.
    Stream(StreamReceiveError),
}

impl fmt::Display for ConnectionReceiveError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateStream => out.write_str("QUIC receive stream is already registered"),
            Self::InvalidStorage => out.write_str("insufficient QUIC receive stream storage"),
            Self::Capacity => out.write_str("QUIC receive stream capacity exhausted"),
            Self::UnknownStream => out.write_str("QUIC receive stream is not registered"),
            Self::FlowControl => out.write_str("QUIC frame exceeds advertised connection credit"),
            Self::Stream(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for ConnectionReceiveError {}

/// Failure atomically admitting a peer stream and its receive direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerReceiveRegistrationError {
    /// The peer stream ID cannot open in this class.
    Opening(StreamOpeningError),
    /// The receive storage or metadata is unavailable.
    Receive(ConnectionReceiveError),
}

impl fmt::Display for PeerReceiveRegistrationError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Opening(error) => fmt::Display::fmt(error, out),
            Self::Receive(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for PeerReceiveRegistrationError {}

/// Connection receive state using borrowed data and presence slices.
pub type ConnectionReceive<'a> = BufferedConnectionReceive<(&'a mut [u8], &'a mut [u8])>;

/// Connection-level MAX_DATA accounting for registered STREAM receive directions.
///
/// Shares the exact stream-local reassembly model, with a bounded metadata
/// table and caller-owned receive buffers. Charges the sum of stream end-offset
/// high watermarks (RFC 9000 §4.1), not the count of distinct buffered bytes.
/// The driver owns opening counters and frame policy. With terminal storage
/// released, final-size metadata remains registered under the same bound.
pub struct BufferedConnectionReceive<S> {
    streams: HashMap<StreamId, BufferedStreamReceive<S>>,
    capacity: usize,
    limit: VarInt,
    used: VarInt,
}

impl<'a> ConnectionReceive<'a> {
    /// Registers one validated incoming stream ID using borrowed storage.
    /// The caller checks negotiated stream class, initiator and ordinal.
    pub fn register(
        &mut self,
        id: StreamId,
        bytes: &'a mut [u8],
        occupancy: &'a mut [u8],
        limit: VarInt,
    ) -> Result<(), ConnectionReceiveError> {
        self.register_storage(id, (bytes, occupancy), limit)
    }

    /// Admit a verified peer opening using borrowed storage and the locally
    /// advertised receive credit. See [Self::register_peer_storage].
    pub fn register_peer(
        &mut self,
        id: StreamId,
        bytes: &'a mut [u8],
        occupancy: &'a mut [u8],
        local: EndpointRole,
        advertised: InitialCredit,
        opening: &mut StreamOpening,
    ) -> Result<(), PeerReceiveRegistrationError> {
        self.register_peer_storage(id, (bytes, occupancy), local, advertised, opening)
    }
}

impl<S: ReceiveWindowStorage> BufferedConnectionReceive<S> {
    /// Starts with the advertised connection limit and a separate metadata cap.
    pub fn new(limit: VarInt, capacity: usize) -> Self {
        Self {
            streams: HashMap::new(),
            capacity,
            limit,
            used: VarInt::ZERO,
        }
    }

    /// The current connection receive limit, expressed as cumulative bytes.
    pub const fn limit(&self) -> VarInt {
        self.limit
    }

    /// Accounts for a newly advertised limit; lower values are ignored.
    pub fn increase_limit(&mut self, limit: VarInt) {
        self.limit = self.limit.max(limit);
    }

    /// Sum of the highest accepted stream offsets, independent of reads.
    pub const fn used(&self) -> VarInt {
        self.used
    }

    /// Registers one validated incoming stream ID with caller-provided storage.
    /// Consumes the storage, returning an owned lease by drop on refusal.
    /// The caller checks negotiated stream class, initiator and ordinal.
    pub fn register_storage(
        &mut self,
        id: StreamId,
        storage: S,
        limit: VarInt,
    ) -> Result<(), ConnectionReceiveError> {
        self.reserve_registration(id)?;
        self.insert_reserved(id, storage, limit)
    }

    fn reserve_registration(&mut self, id: StreamId) -> Result<(), ConnectionReceiveError> {
        if self.streams.contains_key(&id) {
            return Err(ConnectionReceiveError::DuplicateStream);
        }
        if self.streams.len() == self.capacity || self.streams.try_reserve(1).is_err() {
            return Err(ConnectionReceiveError::Capacity);
        }
        Ok(())
    }

    fn insert_reserved(
        &mut self,
        id: StreamId,
        storage: S,
        limit: VarInt,
    ) -> Result<(), ConnectionReceiveError> {
        let stream = BufferedStreamReceive::with_storage(storage, limit)
            .ok_or(ConnectionReceiveError::InvalidStorage)?;
        self.streams.insert(id, stream);
        Ok(())
    }

    /// Admit a peer-initiated stream after verifying the opening frame, using
    /// the receive credit the local endpoint advertised in its transport parameters.
    /// The class counter may include later MAX_STREAMS increases. A failed
    /// registration leaves its opening watermark unchanged. Implicit lower
    /// ordinals need no storage until the driver registers them separately.
    /// Owned storage is returned on refusal and stays with the registered
    /// direction until terminal release or connection drop.
    pub fn register_peer_storage(
        &mut self,
        id: StreamId,
        storage: S,
        local: EndpointRole,
        advertised: InitialCredit,
        opening: &mut StreamOpening,
    ) -> Result<(), PeerReceiveRegistrationError> {
        self.register_peer_storage_with(id, local, advertised, opening, || Some(storage))
    }

    /// The lazy form of [Self::register_peer_storage] for a frame authenticated
    /// by the driver. Acquire storage only after stream-class and metadata admission.
    /// Returning `None` reports local capacity pressure without advancing the
    /// opening counter or installing a stream. The caller can retry an
    /// authenticated frame if it retains that frame and its receive authority.
    pub fn register_peer_storage_with(
        &mut self,
        id: StreamId,
        local: EndpointRole,
        advertised: InitialCredit,
        opening: &mut StreamOpening,
        acquire: impl FnOnce() -> Option<S>,
    ) -> Result<(), PeerReceiveRegistrationError> {
        if id.initiator() == local {
            return Err(PeerReceiveRegistrationError::Opening(
                StreamOpeningError::WrongClass,
            ));
        }
        let count = opening
            .checked_observation(id)
            .map_err(PeerReceiveRegistrationError::Opening)?;
        // The advertiser is this receiver, and therefore the peer from the
        // point of view of the sender whose byte limit is selected here.
        let limit = advertised
            .send_limit(id, local)
            .expect("peer-initiated streams can send");
        self.reserve_registration(id)
            .map_err(PeerReceiveRegistrationError::Receive)?;
        let storage = acquire().ok_or(PeerReceiveRegistrationError::Receive(
            ConnectionReceiveError::Capacity,
        ))?;
        self.insert_reserved(id, storage, limit)
            .map_err(PeerReceiveRegistrationError::Receive)?;
        opening.record_observation(count);
        Ok(())
    }

    /// Reads the stream's state and borrows available output without copying.
    pub fn stream(&self, id: StreamId) -> Option<&BufferedStreamReceive<S>> {
        self.streams.get(&id)
    }

    /// Reads a registered direction without reducing cumulative flow-control usage.
    /// Only call this after the driver has accepted all controls from the packet.
    pub fn read_into(
        &mut self,
        id: StreamId,
        output: &mut [u8],
    ) -> Result<StreamRead, ConnectionReceiveError> {
        self.streams
            .get_mut(&id)
            .map(|stream| stream.read_into(output))
            .ok_or(ConnectionReceiveError::UnknownStream)
    }

    /// Returns storage once after EOF or reset without reopening the stream ID
    /// or reducing cumulative connection usage. Pending bytes are never discarded.
    /// Returns false for unknown, non-terminal or previously released streams.
    pub fn release_terminal_storage(&mut self, id: StreamId) -> bool {
        self.streams
            .get_mut(&id)
            .is_some_and(BufferedStreamReceive::release_terminal_storage)
    }

    /// Raises the advertised credit for an existing stream.
    pub fn increase_stream_limit(&mut self, id: StreamId, limit: VarInt) -> bool {
        let Some(stream) = self.streams.get_mut(&id) else {
            return false;
        };
        stream.increase_limit(limit);
        true
    }

    /// Consumes readable bytes of a stream without reducing cumulative usage.
    pub fn consume(&mut self, id: StreamId, amount: usize) -> bool {
        self.streams
            .get_mut(&id)
            .is_some_and(|stream| stream.consume(amount))
    }

    /// Admits an authenticated RESET_STREAM. The final size consumes
    /// cumulative credit, including missing bytes, but a repeated reset
    /// charges nothing. Invalid limits leave both levels unchanged.
    pub fn reset(
        &mut self,
        id: StreamId,
        final_size: VarInt,
        code: ApplicationErrorCode,
    ) -> Result<(), ConnectionReceiveError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(ConnectionReceiveError::UnknownStream)?;
        stream
            .validate_reset(final_size)
            .map_err(ConnectionReceiveError::Stream)?;
        let (next, _) = crate::stream_offsets::charge(
            self.used,
            self.limit,
            stream.highest_received(),
            final_size,
        )
        .ok_or(ConnectionReceiveError::FlowControl)?;
        stream.apply_reset(final_size, code);
        self.used = next;
        Ok(())
    }

    /// Admits a packet-verified STREAM frame under both receive limits.
    /// Failed admission leaves the stream state and connection credit unchanged.
    pub fn receive(
        &mut self,
        id: StreamId,
        offset: VarInt,
        data: &[u8],
        fin: bool,
    ) -> Result<usize, ConnectionReceiveError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(ConnectionReceiveError::UnknownStream)?;
        let end = stream
            .validated_end(offset, data.len(), fin)
            .map_err(ConnectionReceiveError::Stream)?;
        let (next, _) =
            crate::stream_offsets::charge(self.used, self.limit, stream.highest_received(), end)
                .ok_or(ConnectionReceiveError::FlowControl)?;
        let added = stream
            .insert_validated(offset, data, fin, end)
            .map_err(ConnectionReceiveError::Stream)?;
        self.used = next;
        Ok(added)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ReceiveWindowError;

    fn n(value: u64) -> VarInt {
        VarInt::new(value).unwrap()
    }
    fn id(value: u64) -> StreamId {
        StreamId::new(value).unwrap()
    }

    #[test]
    fn owned_stream_storage_drops_on_refusal_and_returns_with_connection() {
        use crate::{ContiguousReceiveStorage, Direction};
        use core::cell::Cell;

        struct Tracked<'a> {
            bytes: [u8; 9],
            releases: &'a Cell<usize>,
        }
        impl AsRef<[u8]> for Tracked<'_> {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }
        impl AsMut<[u8]> for Tracked<'_> {
            fn as_mut(&mut self) -> &mut [u8] {
                &mut self.bytes
            }
        }
        impl Drop for Tracked<'_> {
            fn drop(&mut self) {
                self.releases.set(self.releases.get() + 1);
            }
        }

        let releases = Cell::new(0);
        let acquire = || {
            ContiguousReceiveStorage::new(
                Tracked {
                    bytes: [0xff; 9],
                    releases: &releases,
                },
                8,
            )
            .unwrap()
        };
        let mut connection = BufferedConnectionReceive::new(n(9), 1);
        let offered = InitialCredit {
            bidi_remote: n(8),
            streams_bidi: n(2),
            ..Default::default()
        };
        let mut opening =
            StreamOpening::new(EndpointRole::Client, Direction::Bidirectional, n(2)).unwrap();
        connection
            .register_peer_storage(
                id(0),
                acquire(),
                EndpointRole::Server,
                offered,
                &mut opening,
            )
            .unwrap();
        assert_eq!(
            connection.register_peer_storage(
                id(4),
                acquire(),
                EndpointRole::Server,
                offered,
                &mut opening
            ),
            Err(PeerReceiveRegistrationError::Receive(
                ConnectionReceiveError::Capacity
            ))
        );
        assert_eq!(opening.opened_count(), n(1));
        assert_eq!(releases.get(), 1);
        assert_eq!(connection.receive(id(0), n(0), b"abc", true), Ok(3));
        assert_eq!(connection.stream(id(0)).unwrap().front(), b"abc");
        drop(connection);
        assert_eq!(releases.get(), 2);
    }

    #[test]
    fn retired_buffers_leave_final_sizes_and_connection_credit_intact() {
        let (mut a, mut b, mut c, mut marks_a, mut marks_b, mut marks_c) =
            ([0; 8], [0; 8], [0; 8], [0; 1], [0; 1], [0; 1]);
        let mut connection = ConnectionReceive::new(n(7), 3);
        connection
            .register(id(0), &mut a, &mut marks_a, n(8))
            .unwrap();
        connection
            .register(id(4), &mut b, &mut marks_b, n(8))
            .unwrap();
        assert!(!connection.release_terminal_storage(id(8)));
        assert_eq!(connection.receive(id(0), n(2), b"c", true), Ok(1));
        assert!(
            !connection.release_terminal_storage(id(0)),
            "FIN alone is not EOF"
        );
        assert_eq!(connection.receive(id(0), n(0), b"ab", false), Ok(2));
        let mut output = [0; 4];
        assert!(
            !connection.release_terminal_storage(id(0)),
            "unread bytes are still live"
        );
        assert_eq!(
            connection.read_into(id(0), &mut output),
            Ok(StreamRead::Data(core::num::NonZeroUsize::new(3).unwrap()))
        );
        assert_eq!(&output[..3], b"abc");
        assert!(connection.release_terminal_storage(id(0)));
        assert!(!connection.release_terminal_storage(id(0)));
        assert_eq!(
            connection.read_into(id(0), &mut output),
            Ok(StreamRead::Finished)
        );
        assert!(connection.consume(id(0), 0));
        assert!(!connection.consume(id(0), 1));
        assert_eq!(connection.receive(id(0), n(2), b"c", true), Ok(0));
        assert_eq!(
            connection.receive(id(0), n(2), b"", true),
            Err(ConnectionReceiveError::Stream(
                StreamReceiveError::FinalSize
            ))
        );
        assert_eq!(
            connection.reset(id(0), n(3), ApplicationErrorCode::new(9).unwrap()),
            Ok(())
        );
        assert_eq!(
            connection.read_into(id(0), &mut output),
            Ok(StreamRead::Finished)
        );
        assert_eq!(connection.used(), n(3));

        let reset_code = ApplicationErrorCode::new(23).unwrap();
        assert_eq!(connection.receive(id(4), n(1), b"x", false), Ok(1));
        assert_eq!(connection.reset(id(4), n(4), reset_code), Ok(()));
        assert!(connection.release_terminal_storage(id(4)));
        assert_eq!(
            connection.reset(id(4), n(4), ApplicationErrorCode::new(24).unwrap()),
            Ok(())
        );
        assert_eq!(connection.receive(id(4), n(3), b"x", true), Ok(0));
        assert_eq!(
            connection.reset(id(4), n(3), reset_code),
            Err(ConnectionReceiveError::Stream(
                StreamReceiveError::FinalSize
            ))
        );
        assert_eq!(
            connection.read_into(id(4), &mut output),
            Ok(StreamRead::Reset(reset_code))
        );
        assert_eq!(connection.stream(id(4)).unwrap().highest_received(), n(4));
        assert_eq!(connection.used(), n(7));
        assert_eq!(
            connection.register(id(0), &mut c, &mut marks_c, n(8)),
            Err(ConnectionReceiveError::DuplicateStream)
        );
    }

    #[test]
    fn lazy_peer_registration_never_acquires_storage_for_refused_streams() {
        use crate::Direction;
        let mut connection = ConnectionReceive::new(n(9), 1);
        let offered = InitialCredit {
            bidi_remote: n(8),
            streams_bidi: n(2),
            ..Default::default()
        };
        let mut opening =
            StreamOpening::new(EndpointRole::Client, Direction::Bidirectional, n(2)).unwrap();
        let mut bytes = [0; 8];
        let mut marks = [0; 1];
        for (invalid, failure) in [
            (id(1), StreamOpeningError::WrongClass),
            (id(2), StreamOpeningError::WrongClass),
            (id(8), StreamOpeningError::StreamLimit),
        ] {
            assert_eq!(
                connection.register_peer_storage_with(
                    invalid,
                    EndpointRole::Server,
                    offered,
                    &mut opening,
                    || panic!("invalid stream acquired storage")
                ),
                Err(PeerReceiveRegistrationError::Opening(failure))
            );
        }
        assert_eq!(
            connection.register_peer_storage_with(
                id(4),
                EndpointRole::Server,
                offered,
                &mut opening,
                || None
            ),
            Err(PeerReceiveRegistrationError::Receive(
                ConnectionReceiveError::Capacity
            ))
        );
        assert_eq!(opening.opened_count(), VarInt::ZERO);
        assert!(connection.stream(id(4)).is_none());
        assert_eq!(connection.used(), VarInt::ZERO);
        connection
            .register_peer_storage_with(id(4), EndpointRole::Server, offered, &mut opening, || {
                Some((&mut bytes[..], &mut marks[..]))
            })
            .unwrap();
        assert_eq!(opening.opened_count(), n(2));
        for (refused, failure) in [
            (id(4), ConnectionReceiveError::DuplicateStream),
            (id(0), ConnectionReceiveError::Capacity),
        ] {
            assert_eq!(
                connection.register_peer_storage_with(
                    refused,
                    EndpointRole::Server,
                    offered,
                    &mut opening,
                    || panic!("duplicate or full metadata acquired storage")
                ),
                Err(PeerReceiveRegistrationError::Receive(failure))
            );
        }
        assert_eq!(connection.receive(id(4), n(0), b"dns", true), Ok(3));
        assert_eq!(connection.stream(id(4)).unwrap().front(), b"dns");
    }

    #[test]
    fn peer_receive_registration_commits_opening_only_with_valid_storage_and_credit() {
        use crate::Direction;

        let mut connection = ConnectionReceive::new(n(20), 2);
        let mut opening =
            StreamOpening::new(EndpointRole::Client, Direction::Bidirectional, n(3)).unwrap();
        let initial = InitialCredit {
            bidi_remote: n(4),
            bidi_local: n(18),
            uni: n(1),
            streams_bidi: n(3),
            ..InitialCredit::default()
        };
        let (mut a, mut b, mut c, mut scratch) = ([0; 8], [0; 8], [0; 8], [0; 8]);
        let (mut am, mut cm, mut sm, mut empty) = ([0; 1], [0; 1], [0; 1], []);
        let local = EndpointRole::Server;
        assert_eq!(
            connection.register_peer(id(12), &mut scratch, &mut sm, local, initial, &mut opening),
            Err(PeerReceiveRegistrationError::Opening(
                StreamOpeningError::StreamLimit
            ))
        );
        assert_eq!(
            connection.register_peer(id(1), &mut a, &mut am, local, initial, &mut opening),
            Err(PeerReceiveRegistrationError::Opening(
                StreamOpeningError::WrongClass
            ))
        );
        assert_eq!(
            connection.register_peer(id(8), &mut b, &mut empty, local, initial, &mut opening),
            Err(PeerReceiveRegistrationError::Receive(
                ConnectionReceiveError::InvalidStorage
            ))
        );
        assert_eq!(opening.opened_count(), n(0));
        assert!(connection.stream(id(8)).is_none());
        assert_eq!(
            connection.register_peer(id(4), &mut c, &mut cm, local, initial, &mut opening),
            Ok(())
        );
        assert_eq!(opening.opened_count(), n(2));
        let (mut lower, mut lower_m) = ([0; 8], [0; 1]);
        connection
            .register_peer(
                id(0),
                &mut lower,
                &mut lower_m,
                local,
                initial,
                &mut opening,
            )
            .unwrap();
        assert_eq!(opening.opened_count(), n(2));
        let (mut extra, mut extra_m) = ([0; 8], [0; 1]);
        assert_eq!(
            connection.register_peer(
                id(8),
                &mut extra,
                &mut extra_m,
                local,
                initial,
                &mut opening
            ),
            Err(PeerReceiveRegistrationError::Receive(
                ConnectionReceiveError::Capacity
            ))
        );
        assert_eq!(opening.opened_count(), n(2));
        assert_eq!(
            connection.receive(id(4), n(0), b"abcde", false),
            Err(ConnectionReceiveError::Stream(
                StreamReceiveError::FlowControl
            ))
        );
        assert_eq!(connection.used(), n(0));
        assert_eq!(connection.receive(id(4), n(0), b"abcd", true), Ok(4));
        assert_eq!(connection.used(), n(4));
    }

    #[test]
    fn peer_unidirectional_registration_uses_its_own_counter_and_byte_limit() {
        use crate::Direction;

        let mut connection = ConnectionReceive::new(n(20), 2);
        let mut opening =
            StreamOpening::new(EndpointRole::Server, Direction::Unidirectional, n(1)).unwrap();
        let initial = InitialCredit {
            streams_uni: n(1),
            bidi_remote: n(18),
            uni: n(1),
            ..InitialCredit::default()
        };
        let (mut data, mut unused) = ([0; 8], [0; 8]);
        let (mut bitmap, mut unused_bitmap) = ([0; 1], [0; 1]);
        let local = EndpointRole::Client;
        assert_eq!(
            connection.register_peer(
                id(1),
                &mut unused,
                &mut unused_bitmap,
                local,
                initial,
                &mut opening
            ),
            Err(PeerReceiveRegistrationError::Opening(
                StreamOpeningError::WrongClass
            )),
        );
        assert_eq!(opening.opened_count(), n(0));
        connection
            .register_peer(id(3), &mut data, &mut bitmap, local, initial, &mut opening)
            .unwrap();
        assert_eq!(opening.opened_count(), n(1));
        assert_eq!(
            connection.receive(id(3), n(0), b"xx", false),
            Err(ConnectionReceiveError::Stream(
                StreamReceiveError::FlowControl
            ))
        );
        assert_eq!(connection.receive(id(3), n(0), b"x", true), Ok(1));
    }

    #[test]
    fn application_reads_across_wrap_without_confusing_gaps_reset_or_eof() {
        use core::num::NonZeroUsize;

        let (mut a, mut b) = ([0; 4], [0; 4]);
        let (mut am, mut bm) = ([0; 1], [0; 1]);
        let mut connection = ConnectionReceive::new(n(16), 2);
        connection.register(id(0), &mut a, &mut am, n(8)).unwrap();
        connection.register(id(4), &mut b, &mut bm, n(8)).unwrap();
        let data = |len| Ok(StreamRead::Data(NonZeroUsize::new(len).unwrap()));
        let mut output = [0xff; 5];
        assert_eq!(
            connection.read_into(id(8), &mut output),
            Err(ConnectionReceiveError::UnknownStream)
        );
        assert_eq!(
            connection.read_into(id(0), &mut []),
            Ok(StreamRead::EmptyOutput)
        );
        assert_eq!(
            connection.read_into(id(0), &mut output),
            Ok(StreamRead::Pending)
        );
        assert_eq!(output, [0xff; 5]);
        connection.receive(id(0), n(0), b"abc", false).unwrap();
        assert_eq!(connection.read_into(id(0), &mut output[..2]), data(2));
        assert_eq!(&output, b"ab\xff\xff\xff");
        connection.receive(id(0), n(4), b"ef", true).unwrap();
        assert_eq!(connection.read_into(id(0), &mut output), data(1));
        assert_eq!(&output, b"cb\xff\xff\xff");
        assert_eq!(
            connection.read_into(id(0), &mut output),
            Ok(StreamRead::Pending)
        );
        connection.receive(id(0), n(3), b"d", false).unwrap();
        assert_eq!(connection.read_into(id(0), &mut output), data(3));
        assert_eq!(&output, b"def\xff\xff");
        assert_eq!(
            connection.read_into(id(0), &mut []),
            Ok(StreamRead::Finished)
        );
        connection.receive(id(4), n(0), b"x", false).unwrap();
        let code = ApplicationErrorCode::new(12).unwrap();
        connection.reset(id(4), n(1), code).unwrap();
        assert_eq!(
            connection.read_into(id(4), &mut output),
            Ok(StreamRead::Reset(code))
        );
        assert_eq!(&output, b"def\xff\xff");
        assert_eq!(connection.used(), n(7));
    }

    #[test]
    fn reset_retires_unread_data_without_eof_and_charges_final_size_once() {
        let (mut a, mut b) = ([0; 8], [0; 8]);
        let (mut am, mut bm) = ([0; 1], [0; 1]);
        let mut connection = ConnectionReceive::new(n(10), 2);
        connection.register(id(0), &mut a, &mut am, n(8)).unwrap();
        connection.register(id(4), &mut b, &mut bm, n(8)).unwrap();
        let code = ApplicationErrorCode::new(3).unwrap();
        assert_eq!(connection.receive(id(0), n(0), b"abc", false), Ok(3));
        assert_eq!(connection.receive(id(4), n(0), b"xyz", true), Ok(3));
        assert_eq!(
            connection.reset(id(0), n(8), code),
            Err(ConnectionReceiveError::FlowControl)
        );
        assert_eq!(connection.used(), n(6));
        assert_eq!(connection.stream(id(0)).unwrap().front(), b"abc");
        assert_eq!(connection.reset(id(0), n(7), code), Ok(()));
        assert_eq!(connection.used(), n(10));
        assert_eq!(
            connection.reset(id(0), n(7), ApplicationErrorCode::new(7).unwrap()),
            Ok(())
        );
        let stream = connection.stream(id(0)).unwrap();
        assert!(!stream.is_finished() && stream.front().is_empty());
        assert_eq!(stream.reset_code(), Some(code));
        assert_eq!(connection.receive(id(0), n(3), b"late", true), Ok(0));
        assert_eq!(
            connection.reset(id(0), n(6), code),
            Err(ConnectionReceiveError::Stream(
                StreamReceiveError::FinalSize
            ))
        );
        assert_eq!(connection.used(), n(10));
        assert_eq!(connection.stream(id(4)).unwrap().front(), b"xyz");
        assert!(connection.consume(id(4), 3));
        assert_eq!(connection.reset(id(4), n(3), code), Ok(()));
        assert!(connection.stream(id(4)).unwrap().is_finished());
        assert_eq!(connection.stream(id(4)).unwrap().reset_code(), None);
    }

    #[test]
    fn charges_sparse_offsets_across_streams_but_not_retransmissions() {
        let (mut a, mut b) = ([0; 8], [0; 8]);
        let (mut am, mut bm) = ([0; 1], [0; 1]);
        let mut connection = ConnectionReceive::new(n(10), 2);
        connection.register(id(0), &mut a, &mut am, n(8)).unwrap();
        connection.register(id(4), &mut b, &mut bm, n(8)).unwrap();
        assert_eq!(connection.receive(id(0), n(7), b"h", true), Ok(1));
        assert_eq!(connection.used(), n(8));
        assert_eq!(connection.receive(id(0), n(0), b"abcdefg", false), Ok(7));
        assert_eq!(connection.used(), n(8));
        assert!(connection.consume(id(0), 8));
        assert!(connection.stream(id(0)).unwrap().is_finished());
        assert_eq!(connection.receive(id(0), n(7), b"h", true), Ok(0));
        assert_eq!(
            connection.receive(id(4), n(3), b"d", true),
            Err(ConnectionReceiveError::FlowControl)
        );
        assert_eq!(connection.stream(id(4)).unwrap().final_size(), None);
        connection.increase_limit(n(12));
        connection.increase_limit(n(11));
        assert_eq!(connection.limit(), n(12));
        assert_eq!(connection.receive(id(4), n(0), b"abcd", true), Ok(4));
        assert_eq!(connection.used(), n(12));
        assert_eq!(connection.stream(id(4)).unwrap().front(), b"abcd");
    }

    #[test]
    fn invalid_fragments_and_registration_do_not_leak_connection_credit() {
        let (mut a, mut b, mut c, mut invalid) = ([0; 4], [0; 4], [0; 4], [0; 4]);
        let (mut am, mut bm, mut cm, mut dm, mut empty) = ([0; 1], [0; 1], [0; 1], [0; 1], []);
        let mut d = [0; 4];
        let mut connection = ConnectionReceive::new(n(10), 2);
        assert_eq!(
            connection.register(id(0), &mut invalid, &mut empty, n(8)),
            Err(ConnectionReceiveError::InvalidStorage)
        );
        connection.register(id(0), &mut a, &mut am, n(8)).unwrap();
        connection.register(id(4), &mut b, &mut bm, n(2)).unwrap();
        assert_eq!(
            connection.register(id(0), &mut c, &mut cm, n(8)),
            Err(ConnectionReceiveError::DuplicateStream)
        );
        assert_eq!(
            connection.register(id(8), &mut d, &mut dm, n(8)),
            Err(ConnectionReceiveError::Capacity)
        );
        assert_eq!(
            connection.receive(id(8), n(0), b"", true),
            Err(ConnectionReceiveError::UnknownStream)
        );
        assert_eq!(
            connection.receive(id(0), n(6), b"g", true),
            Err(ConnectionReceiveError::Stream(StreamReceiveError::Window(
                ReceiveWindowError::WindowExceeded
            )))
        );
        assert_eq!(
            connection.receive(id(4), n(2), b"x", false),
            Err(ConnectionReceiveError::Stream(
                StreamReceiveError::FlowControl
            ))
        );
        assert_eq!(connection.used(), n(0));
        assert!(connection.increase_stream_limit(id(4), n(4)));
        assert_eq!(connection.receive(id(4), n(0), b"abcd", true), Ok(4));
        assert_eq!(connection.used(), n(4));
    }
}

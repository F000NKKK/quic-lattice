use core::fmt;
use std::collections::HashMap;

use crate::{
    ApplicationErrorCode, StreamId, StreamRead, StreamReceive, StreamReceiveError, VarInt,
};

/// Failure registering a receive direction or admitting its STREAM data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectionReceiveError {
    /// This stream was already registered.
    DuplicateStream,
    /// Stream storage is too small for a receive window and its bitmap.
    InvalidStorage,
    /// The local metadata bound or its allocation limit was reached.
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
            Self::Capacity => out.write_str("QUIC receive stream metadata capacity exhausted"),
            Self::UnknownStream => out.write_str("QUIC receive stream is not registered"),
            Self::FlowControl => out.write_str("QUIC frame exceeds advertised connection credit"),
            Self::Stream(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for ConnectionReceiveError {}

/// Connection-level MAX_DATA accounting for registered STREAM receive directions.
///
/// Shares the exact stream-local reassembly model, with a bounded metadata
/// table and caller-owned receive buffers. Charges the sum of stream end-offset
/// high watermarks (RFC 9000 §4.1), not the count of distinct buffered bytes.
/// Stream initiation, negotiated MAX_STREAMS and retirement
/// are outside this model; completed entries remain registered.
pub struct ConnectionReceive<'a> {
    streams: HashMap<StreamId, StreamReceive<'a>>,
    capacity: usize,
    limit: VarInt,
    used: VarInt,
}

impl<'a> ConnectionReceive<'a> {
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

    /// Registers one validated incoming stream ID and its caller-provided storage.
    /// The caller checks negotiated stream class, initiator and ordinal.
    pub fn register(
        &mut self,
        id: StreamId,
        bytes: &'a mut [u8],
        occupancy: &'a mut [u8],
        limit: VarInt,
    ) -> Result<(), ConnectionReceiveError> {
        if self.streams.contains_key(&id) {
            return Err(ConnectionReceiveError::DuplicateStream);
        }
        if self.streams.len() == self.capacity || self.streams.try_reserve(1).is_err() {
            return Err(ConnectionReceiveError::Capacity);
        }
        let stream = StreamReceive::new(bytes, occupancy, limit)
            .ok_or(ConnectionReceiveError::InvalidStorage)?;
        self.streams.insert(id, stream);
        Ok(())
    }

    /// Reads the stream's state and borrows available output without copying.
    pub fn stream(&self, id: StreamId) -> Option<&StreamReceive<'a>> {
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

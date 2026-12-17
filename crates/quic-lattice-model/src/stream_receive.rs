use core::{fmt, num::NonZeroUsize};

use crate::{
    ApplicationErrorCode, BufferedReceiveWindow, ReceiveWindowError, ReceiveWindowStorage, VarInt,
};

/// Failure admitting a QUIC STREAM range into one receive direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamReceiveError {
    /// Offset plus payload length is outside the QUIC integer range.
    Range,
    /// The frame exceeds the currently advertised per-stream credit.
    FlowControl,
    /// A frame contradicts the final size or the highest previously received offset.
    FinalSize,
    /// The underlying reassembly buffer refused the fragment.
    Window(ReceiveWindowError),
}

impl fmt::Display for StreamReceiveError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Range => out.write_str("QUIC STREAM frame exceeds the 62-bit byte range"),
            Self::FlowControl => {
                out.write_str("QUIC STREAM frame exceeds the advertised stream limit")
            }
            Self::FinalSize => out.write_str("QUIC STREAM frame contradicts the final size"),
            Self::Window(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for StreamReceiveError {}

/// Result of a synchronous, nonblocking application read from a receive window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamRead {
    /// This many bytes were copied and consumed, possibly across a ring wrap.
    Data(NonZeroUsize),
    /// No contiguous bytes are ready; this does not imply end of stream.
    Pending,
    /// The output was empty and the stream has not ended.
    EmptyOutput,
    /// The application consumed all bytes through FIN.
    Finished,
    /// The receive direction was reset, with the original application code.
    Reset(ApplicationErrorCode),
}

/// Receive state backed by borrowed data and presence slices.
pub type StreamReceive<'a> = BufferedStreamReceive<(&'a mut [u8], &'a mut [u8])>;

/// Receive-side data, FIN and RESET_STREAM accounting for one QUIC stream direction.
///
/// Applies the per-stream limits from RFC 9000 §§4.1 and 4.5.
/// The caller still handles connection credit, stream roles and limits,
/// and windows advertised to the peer. Feed only admitted frames. The backing buffer and bitmap are provided by the caller.
pub struct BufferedStreamReceive<S> {
    window: Option<BufferedReceiveWindow<S>>,
    limit: VarInt,
    highest: VarInt,
    final_size: Option<VarInt>,
    reset: Option<ApplicationErrorCode>,
}

impl<'a> StreamReceive<'a> {
    /// Starts a stream at offset zero, with the supplied advertised byte limit.
    pub fn new(bytes: &'a mut [u8], occupancy: &'a mut [u8], limit: VarInt) -> Option<Self> {
        Self::with_storage((bytes, occupancy), limit)
    }
}

impl<S: ReceiveWindowStorage> BufferedStreamReceive<S> {
    /// Starts a stream using the supplied borrowed or owned receive storage.
    pub fn with_storage(storage: S, limit: VarInt) -> Option<Self> {
        Some(Self {
            window: Some(BufferedReceiveWindow::with_storage(storage)?),
            limit,
            highest: VarInt::ZERO,
            final_size: None,
            reset: None,
        })
    }

    /// The current per-stream receive credit, expressed as an absolute byte limit.
    pub const fn limit(&self) -> VarInt {
        self.limit
    }

    /// Raises the limit if the caller advertised higher credit. Never reduces it.
    pub fn increase_limit(&mut self, limit: VarInt) {
        self.limit = self.limit.max(limit);
    }

    /// Highest accepted end offset, including a FIN or RESET_STREAM.
    pub const fn highest_received(&self) -> VarInt {
        self.highest
    }

    /// Final offset learned from FIN or RESET_STREAM.
    pub const fn final_size(&self) -> Option<VarInt> {
        self.final_size
    }

    /// True only when the application has consumed all bytes through FIN.
    pub fn is_finished(&self) -> bool {
        self.reset.is_none()
            && self.final_size.is_some_and(|size| {
                self.window
                    .as_ref()
                    .is_none_or(|window| size == window.next_offset())
            })
    }

    /// The first contiguous readable region of the ring buffer, without copying.
    /// If this reaches the end of storage, consume it before borrowing again.
    pub fn front(&self) -> &[u8] {
        if self.reset.is_some() {
            &[]
        } else {
            self.window
                .as_ref()
                .map_or(&[], BufferedReceiveWindow::front)
        }
    }

    /// Consumes at most the length returned by `front()`. Failure changes nothing.
    pub fn consume(&mut self, amount: usize) -> bool {
        if self.reset.is_some() {
            amount == 0
        } else {
            self.window
                .as_mut()
                .map_or(amount == 0, |window| window.consume(amount))
        }
    }

    /// Reads contiguous bytes into application storage without waiting or allocating.
    /// Terminal states take precedence even with an empty output. A read which
    /// delivers the last bytes reports those bytes; the following read reports EOF.
    pub fn read_into(&mut self, output: &mut [u8]) -> StreamRead {
        if let Some(code) = self.reset {
            return StreamRead::Reset(code);
        }
        if self.is_finished() {
            return StreamRead::Finished;
        }
        if output.is_empty() {
            return StreamRead::EmptyOutput;
        }
        let window = self
            .window
            .as_mut()
            .expect("an open receive direction retains its storage");
        NonZeroUsize::new(window.read(output)).map_or(StreamRead::Pending, StreamRead::Data)
    }

    /// Releases the backing storage after EOF or reset, exactly once.
    /// Final size and the application's terminal read state remain available.
    pub fn release_terminal_storage(&mut self) -> bool {
        (self.reset.is_some() || self.is_finished()) && self.window.take().is_some()
    }

    /// Application error from the first accepted reset, distinct from EOF.
    pub const fn reset_code(&self) -> Option<ApplicationErrorCode> {
        self.reset
    }

    /// Accepts a final size and cancels this receive direction. Already
    /// delivered EOF is preserved; unread bytes stop being visible.
    /// Further frame retransmissions must still agree with the final size.
    pub fn reset(
        &mut self,
        final_size: VarInt,
        code: ApplicationErrorCode,
    ) -> Result<(), StreamReceiveError> {
        self.validate_reset(final_size)?;
        self.apply_reset(final_size, code);
        Ok(())
    }

    pub(crate) fn validate_reset(&self, size: VarInt) -> Result<(), StreamReceiveError> {
        if size < self.highest || self.final_size.is_some_and(|known| known != size) {
            return Err(StreamReceiveError::FinalSize);
        }
        if size > self.limit {
            return Err(StreamReceiveError::FlowControl);
        }
        Ok(())
    }

    pub(crate) fn apply_reset(&mut self, size: VarInt, code: ApplicationErrorCode) {
        let finished = self.is_finished();
        self.highest = size;
        self.final_size = Some(size);
        if !finished && self.reset.is_none() {
            self.reset = Some(code);
        }
    }

    /// Inserts one STREAM frame, returning only the number of newly buffered bytes.
    /// No receive state changes on failure.
    pub fn receive(
        &mut self,
        offset: VarInt,
        data: &[u8],
        fin: bool,
    ) -> Result<usize, StreamReceiveError> {
        let end = self.validated_end(offset, data.len(), fin)?;
        self.insert_validated(offset, data, fin, end)
    }

    pub(crate) fn validated_end(
        &self,
        offset: VarInt,
        length: usize,
        fin: bool,
    ) -> Result<VarInt, StreamReceiveError> {
        let end = crate::stream_offsets::end(offset, length).ok_or(StreamReceiveError::Range)?;
        if self
            .final_size
            .is_some_and(|size| end > size || (fin && end != size))
            || (fin && end < self.highest)
        {
            return Err(StreamReceiveError::FinalSize);
        }
        if end > self.limit {
            return Err(StreamReceiveError::FlowControl);
        }
        Ok(end)
    }

    pub(crate) fn insert_validated(
        &mut self,
        offset: VarInt,
        data: &[u8],
        fin: bool,
        end: VarInt,
    ) -> Result<usize, StreamReceiveError> {
        if self.reset.is_some() {
            // Validate late data against the remembered final size, but do
            // not resurrect delivery, fill gaps or charge received bytes.
            return Ok(0);
        }
        let Some(window) = self.window.as_mut() else {
            // Terminal storage was released after the application consumed EOF.
            // Every in-range late fragment is already covered by the final size.
            return Ok(0);
        };
        let added = window
            .insert(offset, data)
            .map_err(StreamReceiveError::Window)?;
        self.highest = self.highest.max(end);
        if fin {
            self.final_size = Some(end);
        }
        Ok(added)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(value: u64) -> VarInt {
        VarInt::new(value).unwrap()
    }

    #[test]
    fn early_fin_sets_final_size_without_turning_a_gap_into_eof() {
        let mut bytes = [0; 8];
        let mut marks = [0; 1];
        let mut stream = StreamReceive::new(&mut bytes, &mut marks, at(8)).unwrap();
        assert_eq!(stream.receive(at(5), b"fg", true), Ok(2));
        assert_eq!(stream.final_size(), Some(at(7)));
        assert_eq!(stream.highest_received(), at(7));
        assert!(!stream.is_finished());
        assert_eq!(stream.front(), b"");
        assert_eq!(stream.receive(at(0), b"abcdef", false), Ok(5));
        assert_eq!(stream.front(), b"abcdefg");
        assert!(stream.consume(3));
        assert_eq!(stream.front(), b"defg");
        assert!(!stream.is_finished());
        assert!(stream.consume(4));
        assert!(stream.is_finished());
        assert_eq!(stream.receive(at(5), b"fg", true), Ok(0));
        assert!(stream.is_finished());
    }

    #[test]
    fn final_size_flow_limit_and_ring_bounds_fail_without_mutating_state() {
        let mut bytes = [0; 6];
        let mut marks = [0; 1];
        let mut stream = StreamReceive::new(&mut bytes, &mut marks, at(8)).unwrap();
        assert_eq!(
            stream.receive(at(7), b"x", true),
            Err(StreamReceiveError::Window(
                ReceiveWindowError::WindowExceeded
            ))
        );
        assert_eq!(
            stream.receive(at(8), b"x", true),
            Err(StreamReceiveError::FlowControl)
        );
        assert_eq!(
            stream.receive(at(VarInt::MAX), b"x", false),
            Err(StreamReceiveError::Range)
        );
        assert_eq!(stream.final_size(), None);
        assert_eq!(stream.highest_received(), at(0));
        assert_eq!(stream.receive(at(3), b"d", false), Ok(1));
        assert_eq!(
            stream.receive(at(2), b"", true),
            Err(StreamReceiveError::FinalSize)
        );
        assert_eq!(
            stream.receive(at(0), b"abcX", true),
            Err(StreamReceiveError::Window(
                ReceiveWindowError::ConflictingOverlap
            ))
        );
        assert_eq!(stream.highest_received(), at(4));
        assert_eq!(stream.final_size(), None);
        assert_eq!(stream.receive(at(0), b"abc", false), Ok(3));
        assert_eq!(stream.receive(at(4), b"", true), Ok(0));
        assert_eq!(
            stream.receive(at(3), b"", true),
            Err(StreamReceiveError::FinalSize)
        );
        assert_eq!(
            stream.receive(at(4), b"e", false),
            Err(StreamReceiveError::FinalSize)
        );
        assert!(stream.consume(4));
        assert!(stream.is_finished());
    }

    #[test]
    fn exposes_wrapping_storage_without_copying_and_only_raises_credit() {
        let mut bytes = [0; 5];
        let ptr = bytes.as_ptr();
        let mut marks = [0; 1];
        let mut stream = StreamReceive::new(&mut bytes, &mut marks, at(4)).unwrap();
        assert_eq!(stream.receive(at(0), b"abcd", false), Ok(4));
        assert_eq!(stream.front().as_ptr(), ptr);
        assert!(stream.consume(4));
        stream.increase_limit(at(9));
        stream.increase_limit(at(3));
        assert_eq!(stream.limit(), at(9));
        assert_eq!(stream.receive(at(4), b"efghi", true), Ok(5));
        assert_eq!(stream.front(), b"e");
        assert!(!stream.consume(2));
        assert_eq!(stream.front().as_ptr(), ptr.wrapping_add(4));
        assert!(stream.consume(1));
        assert_eq!(stream.front(), b"fghi");
        assert_eq!(stream.front().as_ptr(), ptr);
        assert!(stream.consume(4));
        assert!(stream.is_finished());
    }
}

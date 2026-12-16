use core::fmt;
use quic_lattice_model::{
    AckEvidence, BufferedReceiveWindow, ReceiveWindowError, ReceiveWindowStorage,
};
use quic_lattice_wire::{FrameError, FrameRef, V1PacketKind};
use tls_lattice::rustls::quic::{Connection, Error, Space};

use super::{CryptoFlightAckError, CryptoSendFlight, OpenedLongPacket, SentCryptoLong};

/// Failure feeding packet-verified CRYPTO bytes into the TLS provider.
#[derive(Debug)]
pub enum CryptoReceiveError {
    /// This packet belongs to a different packet space.
    WrongSpace,
    /// The packet contains a frame this CRYPTO receive path cannot process.
    UnexpectedFrame,
    /// A frame could not be decoded.
    Frame(FrameError),
    /// Authenticated ACKs are not valid for the selected send flight.
    Ack(CryptoFlightAckError),
    /// The fragment cannot be stored in this receive window.
    Window(ReceiveWindowError),
    /// TLS rejected the ordered handshake data.
    Tls(Error),
}

impl fmt::Display for CryptoReceiveError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSpace => out.write_str("QUIC CRYPTO packet belongs to a different space"),
            Self::UnexpectedFrame => out.write_str("unexpected QUIC frame in CRYPTO receive path"),
            Self::Frame(err) => fmt::Display::fmt(err, out),
            Self::Ack(err) => fmt::Display::fmt(err, out),
            Self::Window(err) => fmt::Display::fmt(err, out),
            Self::Tls(err) => fmt::Display::fmt(err, out),
        }
    }
}

impl std::error::Error for CryptoReceiveError {}

/// CRYPTO receive window with borrowed data and presence slices.
pub type RustlsCryptoReceive<'a> = BufferedRustlsCryptoReceive<(&'a mut [u8], &'a mut [u8])>;

/// Reassembles independently verified long-packet CRYPTO data for one TLS space.
///
/// This receive primitive is not a connection driver. The caller handles
/// loss recovery, ACK scheduling, connection-close routing, and key lifetime.
pub struct BufferedRustlsCryptoReceive<S> {
    kind: V1PacketKind,
    space: Space,
    window: BufferedReceiveWindow<S>,
}

impl<'a> RustlsCryptoReceive<'a> {
    /// Binds caller-provided receive storage to Initial. At least 4096 data
    /// bytes are required, plus the associated presence bitmap (RFC 9000 §7.5).
    pub fn initial(bytes: &'a mut [u8], occupancy: &'a mut [u8]) -> Option<Self> {
        Self::initial_in((bytes, occupancy))
    }

    /// Binds separate caller-provided receive storage to Handshake.
    pub fn handshake(bytes: &'a mut [u8], occupancy: &'a mut [u8]) -> Option<Self> {
        Self::handshake_in((bytes, occupancy))
    }
}

impl<S: ReceiveWindowStorage> BufferedRustlsCryptoReceive<S> {
    pub(crate) const fn space(&self) -> Space {
        self.space
    }

    /// Binds Initial to stable storage, which may own a bounded pool lease.
    pub fn initial_in(storage: S) -> Option<Self> {
        Self::new(V1PacketKind::Initial, Space::Initial, storage)
    }

    /// Binds Handshake to a distinct caller-provided storage value.
    pub fn handshake_in(storage: S) -> Option<Self> {
        Self::new(V1PacketKind::Handshake, Space::Handshake, storage)
    }

    fn new(kind: V1PacketKind, space: Space, storage: S) -> Option<Self> {
        if storage.buffers().0.len() < 4096 {
            return None;
        }
        let window = BufferedReceiveWindow::with_storage(storage)?;
        Some(Self {
            kind,
            space,
            window,
        })
    }

    /// Processes a newly admitted packet with recovery for this space.
    /// No invalid ACK may change the journal or reach the TLS receive window.
    /// TLS/window errors after valid ACKs remain connection failures.
    pub fn feed_with_recovery(
        &mut self,
        packet: &OpenedLongPacket<'_>,
        tls: &mut Connection,
        flight: &mut CryptoSendFlight,
        on_acked: impl FnMut(SentCryptoLong),
        on_evidence: impl FnMut(AckEvidence),
    ) -> Result<usize, CryptoReceiveError> {
        if packet.kind() != self.kind {
            return Err(CryptoReceiveError::WrongSpace);
        }
        flight
            .apply_packet_acks(packet, on_acked, on_evidence)
            .map_err(CryptoReceiveError::Ack)?;
        self.feed(packet, tls)
    }

    /// Processes this admitted packet and delivers contiguous handshake data.
    /// Do not feed packets that the receive history rejected. The result
    /// counts bytes delivered to the configured TLS state, not buffered bytes.
    /// Errors may follow a prior fragment insertion; the session driver must
    /// handle them as protocol failures, not retry this packet in place.
    pub fn feed(
        &mut self,
        packet: &OpenedLongPacket<'_>,
        tls: &mut Connection,
    ) -> Result<usize, CryptoReceiveError> {
        if packet.kind() != self.kind {
            return Err(CryptoReceiveError::WrongSpace);
        }
        let mut bytes = packet.payload();
        while !bytes.is_empty() {
            let (frame, remaining) = FrameRef::parse(bytes).map_err(CryptoReceiveError::Frame)?;
            match frame {
                FrameRef::Crypto { offset, data } => {
                    self.window
                        .insert(offset, data)
                        .map_err(CryptoReceiveError::Window)?;
                }
                FrameRef::Ack(_) | FrameRef::Ping | FrameRef::Padding { .. } => {}
                _ => return Err(CryptoReceiveError::UnexpectedFrame),
            }
            bytes = remaining;
        }
        let mut scratch = [0; 1024];
        let mut delivered = 0;
        loop {
            let count = self.window.read(&mut scratch);
            if count == 0 {
                return Ok(delivered);
            }
            tls.read_hs_in_space(&scratch[..count], self.space)
                .map_err(CryptoReceiveError::Tls)?;
            delivered += count;
        }
    }
}

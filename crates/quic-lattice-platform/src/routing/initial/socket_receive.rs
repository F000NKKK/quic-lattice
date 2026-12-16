use core::fmt;
use std::time::Instant;

use quic_lattice_model::{ReceiveWindowStorage, V1_MAX_CONNECTION_ID_LEN};
use quic_lattice_wire::V1PacketRef;
use tls_lattice::rustls::{RustlsServer, crypto::CryptoProvider};

use crate::packet::{BufferedRustlsCryptoReceive, ReceivedLongPacket};

use super::{
    BufferedPendingInitialTls, InitialAdmissionError, InitialDatagram, InitialHandshakeSlots,
    OriginalInitialRoutes, PendingInitial, PendingInitialTlsError, RegisterInitialRouteError,
    RoutedInitialMut, StartInitialTlsError,
};

/// Dedicated storage and policy values for a tag-verified, newly admitted Initial.
pub struct InitialTlsConfig<'server, S> {
    /// TLS configuration compatible with the supplied Initial key provider.
    pub server: &'server RustlsServer,
    /// Encoded server QUIC transport parameters for this accepted connection.
    pub transport_parameters: Vec<u8>,
    /// Exclusive Initial receive storage; may own a bounded buffer lease.
    pub receive: BufferedRustlsCryptoReceive<S>,
    /// Absolute pending-handshake deadline. It is not refreshed by later packets.
    pub deadline: Instant,
}

/// Result for one original pre-Retry Initial read from the caller's UDP socket.
pub enum InitialTlsDatagram<'packet> {
    /// Existing alias, but the original deadline elapsed before this dispatch.
    Expired,
    /// New attempt refused by address or admission policy; bytes untouched.
    Refused,
    /// First packet opened, but the owner could not provision its TLS state.
    NoSession,
    /// New session published, or one packet admitted on an existing session.
    Received(ReceivedInitialTls<'packet>),
}

/// Packet result plus any unprocessed coalesced suffix in the same receive buffer.
pub struct ReceivedInitialTls<'packet> {
    /// An admitted packet or a duplicate/retired packet number.
    pub packet: ReceivedLongPacket<'packet>,
    /// Bytes after the packet; the caller must route them separately.
    pub remaining: &'packet mut [u8],
    /// Count of contiguous Initial CRYPTO bytes actually delivered to TLS.
    pub delivered: usize,
    /// True only when this read started and published a new pending route.
    pub started: bool,
}

/// Why the original-Initial UDP receive could not advance.
#[derive(Debug)]
pub enum InitialTlsDispatchError {
    /// Framing, original-Initial open, or handshake capacity refusal.
    Admission(InitialAdmissionError),
    /// TLS startup or first CRYPTO feed failed; no route was published.
    Start(StartInitialTlsError),
    /// Existing route rejected the packet; fatal TLS errors require retirement.
    Continue(PendingInitialTlsError),
    /// The completed first receive could not be published within the route limits.
    Register(RegisterInitialRouteError),
}

impl fmt::Display for InitialTlsDispatchError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => fmt::Display::fmt(error, out),
            Self::Start(error) => fmt::Display::fmt(error, out),
            Self::Continue(error) => fmt::Display::fmt(error, out),
            Self::Register(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for InitialTlsDispatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Admission(error) => error,
            Self::Start(error) => error,
            Self::Continue(error) => error,
            Self::Register(error) => error,
        })
    }
}

/// Caller-owned state for tag-verified original Initials.
pub type PendingInitialTlsRoutes<S, T> =
    OriginalInitialRoutes<PendingInitial<BufferedPendingInitialTls<S, T>>>;

impl InitialHandshakeSlots {
    /// Receives a pre-Retry Initial in place. A miss runs admission policy,
    /// verifies the packet, then provisions and publishes one TLS route. The
    /// original ID is copied from the validated prefix, never supplied by policy.
    ///
    /// An existing route ignores both callbacks and advances the same TLS
    /// session. A tag failure never advances history or TLS; a fatal verified
    /// error leaves that route unusable until the socket owner retires it.
    /// No socket, ACK, Retry, or issued-CID promotion is managed here.
    pub fn receive_initial_tls<'packet, 'server, S: ReceiveWindowStorage, T>(
        &self,
        routes: &mut PendingInitialTlsRoutes<S, T>,
        datagram: &'packet mut [u8],
        metadata: InitialDatagram,
        provider: &CryptoProvider,
        admit: impl FnOnce(V1PacketRef<'_>) -> Option<T>,
        provision: impl FnOnce(&T) -> Option<InitialTlsConfig<'server, S>>,
    ) -> Result<InitialTlsDatagram<'packet>, InitialTlsDispatchError> {
        let mut id = [0; V1_MAX_CONNECTION_ID_LEN];
        let mut id_len = 0;
        let result = self
            .try_route_or_open_mut(routes, datagram, metadata, provider, |header| {
                let context = admit(header)?;
                let original = header.destination_id();
                id_len = original.len();
                id[..id_len].copy_from_slice(original);
                Some(context)
            })
            .map_err(InitialTlsDispatchError::Admission)?;
        let received = match result {
            RoutedInitialMut::Expired => return Ok(InitialTlsDatagram::Expired),
            RoutedInitialMut::Refused => return Ok(InitialTlsDatagram::Refused),
            RoutedInitialMut::Existing(routed) => {
                let (packet, delivered) = routed
                    .context
                    .context_mut()
                    .receive(routed.packet)
                    .map_err(InitialTlsDispatchError::Continue)?;
                ReceivedInitialTls {
                    packet,
                    remaining: routed.remaining,
                    delivered,
                    started: false,
                }
            }
            RoutedInitialMut::New(opened) => {
                let Some(config) = provision(opened.context().context()) else {
                    return Ok(InitialTlsDatagram::NoSession);
                };
                if metadata.now >= config.deadline {
                    return Err(InitialTlsDispatchError::Register(
                        RegisterInitialRouteError::Expired,
                    ));
                }
                let started = opened
                    .start_pending_tls(config.server, config.transport_parameters, config.receive)
                    .map_err(InitialTlsDispatchError::Start)?;
                routes
                    .register(
                        metadata.path,
                        &id[..id_len],
                        metadata.now,
                        config.deadline,
                        started.pending,
                    )
                    .map_err(InitialTlsDispatchError::Register)?;
                ReceivedInitialTls {
                    packet: ReceivedLongPacket::New(started.packet),
                    remaining: started.remaining,
                    delivered: started.delivered,
                    started: true,
                }
            }
        };
        Ok(InitialTlsDatagram::Received(received))
    }
}

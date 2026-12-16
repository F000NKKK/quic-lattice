use core::fmt;
use quic_lattice_model::{AckEvidence, AckHistory, ReceiveWindowStorage};
use quic_lattice_wire::V1PacketKind;
use tls_lattice::rustls::{
    RustlsServer,
    quic::{Connection, Error, Keys, Space},
};

use crate::packet::{
    BufferedRustlsCryptoReceive, CryptoReceiveError, CryptoSendFlight, OpenLongPacketError,
    OpenedLongPacket, ReceivedLongPacket, RustlsPacketOpener, SentCryptoLong, V1LongPacketMut,
};

use super::{OpenedClientInitial, PendingInitial};

mod tls_output;
use tls_output::LongTlsDrain;
pub use tls_output::{
    LongTlsQueueProgress, PendingLongTlsOutput, PendingLongTlsOutputError, PendingLongTlsProbe,
    PendingLongTlsQueue, PendingLongTlsSend,
};

/// Failure starting server TLS after Initial tag verification.
#[derive(Debug)]
pub enum StartInitialTlsError {
    /// Caller supplied receive storage for a space other than Initial.
    WrongSpace,
    /// The configured TLS server could not create a QUIC v1 session.
    Start(Error),
    /// The first packet's frames or handshake data were rejected.
    Receive(CryptoReceiveError),
}

impl fmt::Display for StartInitialTlsError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSpace => {
                out.write_str("first Client Initial requires Initial CRYPTO storage")
            }
            Self::Start(error) => write!(out, "cannot start QUIC v1 server TLS: {error}"),
            Self::Receive(error) => write!(out, "cannot feed first Client Initial: {error}"),
        }
    }
}

impl std::error::Error for StartInitialTlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::WrongSpace => None,
            Self::Start(error) => Some(error),
            Self::Receive(error) => Some(error),
        }
    }
}

/// A server TLS session after consuming one verified Client Initial.
pub struct StartedInitialTls<'datagram, T> {
    /// The started TLS session, possibly still waiting for contiguous CRYPTO.
    pub tls: Connection,
    /// The verified packet, keys and untouched suffix, with the original lifetime.
    pub initial: OpenedClientInitial<'datagram, T>,
    /// Number of contiguous Initial CRYPTO bytes actually delivered to TLS.
    pub delivered: usize,
}

impl<'datagram, T> OpenedClientInitial<'datagram, T> {
    /// Starts server TLS and feeds the first packet into a fresh, reserved
    /// Initial CRYPTO window. The caller must enforce connection and address
    /// policy first. This operation does not insert a route, send an ACK,
    /// open a socket or prove that the peer owns its address.
    ///
    /// The caller retains receive-window ownership for later packets. Discard
    /// or reinitialize this window after failure: frame ingestion can have
    /// partially written it. On success, insert this packet number in the new
    /// connection's Initial history without feeding the packet again.
    pub fn start_tls<S: ReceiveWindowStorage>(
        self,
        server: &RustlsServer,
        transport_parameters: Vec<u8>,
        receive: &mut BufferedRustlsCryptoReceive<S>,
    ) -> Result<StartedInitialTls<'datagram, T>, StartInitialTlsError> {
        if receive.space() != Space::Initial {
            return Err(StartInitialTlsError::WrongSpace);
        }
        let mut tls = server
            .start_quic_v1(transport_parameters)
            .map_err(StartInitialTlsError::Start)?;
        let delivered = receive
            .feed(&self.packet, &mut tls)
            .map_err(StartInitialTlsError::Receive)?;
        Ok(StartedInitialTls {
            tls,
            initial: self,
            delivered,
        })
    }
}

/// Per-route server TLS with borrowed receive storage.
pub type PendingInitialTls<'window, T> =
    BufferedPendingInitialTls<(&'window mut [u8], &'window mut [u8]), T>;

/// Started server TLS with borrowed receive storage.
pub type StartedPendingInitialTls<'packet, 'window, T> =
    StartedBufferedPendingInitialTls<'packet, (&'window mut [u8], &'window mut [u8]), T>;

/// Per-route server TLS and Initial receive state. The surrounding
/// [PendingInitial] retains admission capacity until the owner retires it.
pub struct BufferedPendingInitialTls<S, T> {
    tls: Connection,
    keys: Keys,
    receive: BufferedRustlsCryptoReceive<S>,
    history: AckHistory,
    context: T,
    drain: LongTlsDrain,
    failed: bool,
}

/// The first verified Initial and the state to register for follow-up packets.
pub struct StartedBufferedPendingInitialTls<'packet, S, T> {
    /// The opened first packet, already recorded and delivered exactly once.
    pub packet: OpenedLongPacket<'packet>,
    /// Untouched coalesced bytes, remaining in the receive buffer.
    pub remaining: &'packet mut [u8],
    /// Pending connection holding the original handshake permit.
    pub pending: PendingInitial<BufferedPendingInitialTls<S, T>>,
    /// Number of contiguous bytes delivered to the same TLS instance.
    pub delivered: usize,
}

/// Failure receiving a protected long packet on a pending TLS route.
#[derive(Debug)]
pub enum PendingInitialTlsError {
    /// Packet kind or CRYPTO storage does not match the requested receive space.
    WrongSpace,
    /// A previous CRYPTO or TLS failure requires the route to be retired.
    Failed,
    /// Packet protection did not verify; TLS and history are unchanged.
    Packet(OpenLongPacketError<Error>),
    /// Authenticated frames or TLS failed. Retire this attempt.
    Receive(CryptoReceiveError),
}

impl fmt::Display for PendingInitialTlsError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSpace => {
                out.write_str("pending TLS receive packet or storage has the wrong space")
            }
            Self::Failed => out.write_str("pending Initial TLS must be retired"),
            Self::Packet(error) => fmt::Display::fmt(error, out),
            Self::Receive(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for PendingInitialTlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::WrongSpace | Self::Failed => None,
            Self::Packet(error) => Some(error),
            Self::Receive(error) => Some(error),
        }
    }
}

impl<'packet, T> OpenedClientInitial<'packet, PendingInitial<T>> {
    /// Starts TLS after admission and moves the original keys, permit and
    /// caller-owned CRYPTO window into a pending-route value. The first
    /// packet is recorded without re-opening or re-feeding it.
    ///
    /// The socket owner still registers the route, schedules ACKs and deadlines,
    /// and enforces address validation. This is only the Initial receive space.
    pub fn start_pending_tls<S: ReceiveWindowStorage>(
        self,
        server: &RustlsServer,
        transport_parameters: Vec<u8>,
        mut receive: BufferedRustlsCryptoReceive<S>,
    ) -> Result<StartedBufferedPendingInitialTls<'packet, S, T>, StartInitialTlsError> {
        let started = self.start_tls(server, transport_parameters, &mut receive)?;
        let (packet, remaining, keys, pending) = started.initial.into_parts();
        let mut history = AckHistory::new();
        history.record(packet.number());
        let pending = pending.map_context(|context| BufferedPendingInitialTls {
            tls: started.tls,
            keys,
            receive,
            history,
            context,
            drain: LongTlsDrain::new(),
            failed: false,
        });
        Ok(StartedBufferedPendingInitialTls {
            packet,
            remaining,
            pending,
            delivered: started.delivered,
        })
    }
}

impl<S: ReceiveWindowStorage, T> BufferedPendingInitialTls<S, T> {
    /// The context selected by the original admission policy.
    pub const fn context(&self) -> &T {
        &self.context
    }

    /// Verified packet history for this Initial space.
    pub const fn history(&self) -> &AckHistory {
        &self.history
    }

    /// Initial keys for the socket owner to seal outgoing Initial packets.
    pub const fn keys(&self) -> &Keys {
        &self.keys
    }

    /// This route's TLS state, unless it suffered a fatal receive error.
    pub fn tls(&self) -> Option<&Connection> {
        (!self.failed).then_some(&self.tls)
    }

    /// Mutably borrows TLS to drive other verified packet spaces or TLS output.
    /// The Initial CRYPTO window and packet history remain in this route.
    pub fn tls_mut(&mut self) -> Option<&mut Connection> {
        (!self.failed).then_some(&mut self.tls)
    }

    /// Drain one Initial or Handshake output batch from this route's TLS
    /// session. The caller budgets each retained batch and manages sending,
    /// loss recovery, and promotion. Rustls can allocate temporary output
    /// before this limit is checked. An oversized batch aborts this route
    /// rather than dropping TLS bytes and continuing with divergent offsets.
    ///
    /// Do not also call `write_hs` through [Self::tls_mut] while this drain is
    /// in use. Application-level TLS output is left for the promoted session.
    pub fn drain_long_tls_output(
        &mut self,
        retained_bytes: usize,
    ) -> Result<Option<PendingLongTlsOutput>, PendingLongTlsOutputError> {
        if self.failed {
            return Err(PendingLongTlsOutputError::Failed);
        }
        let result = self
            .drain
            .take(retained_bytes, |out| self.tls.write_hs(out));
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    /// Drain into the bounded output queue belonging to this route generation.
    /// A full queue leaves TLS and its offset untouched.
    pub fn stage_long_tls_output(
        &mut self,
        queue: &mut PendingLongTlsQueue,
    ) -> Result<LongTlsQueueProgress, PendingLongTlsOutputError> {
        if self.failed {
            return Err(PendingLongTlsOutputError::Failed);
        }
        queue.stage(|budget| self.drain_long_tls_output(budget))
    }

    /// Verifies and feeds one already-routed Initial in the original UDP
    /// buffer. Duplicate or retired packet numbers deliver no CRYPTO.
    /// On packet-protection failure only the packet bytes may have changed.
    pub fn receive<'packet>(
        &mut self,
        packet: V1LongPacketMut<'packet>,
    ) -> Result<(ReceivedLongPacket<'packet>, usize), PendingInitialTlsError> {
        self.receive_in_initial(packet, BufferedRustlsCryptoReceive::feed)
    }

    /// Reconcile ACKs against the exact Initial send flight while delivering
    /// verified CRYPTO to the original TLS session. The caller must route the
    /// packet and match the flight to this generation before invoking this.
    pub fn receive_initial_with_recovery<'packet>(
        &mut self,
        packet: V1LongPacketMut<'packet>,
        flight: &mut CryptoSendFlight,
        on_acked: impl FnMut(SentCryptoLong),
        on_evidence: impl FnMut(AckEvidence),
    ) -> Result<(ReceivedLongPacket<'packet>, usize), PendingInitialTlsError> {
        self.receive_in_initial(packet, |receive, packet, tls| {
            receive.feed_with_recovery(packet, tls, flight, on_acked, on_evidence)
        })
    }

    fn receive_in_initial<'packet>(
        &mut self,
        packet: V1LongPacketMut<'packet>,
        feed: impl FnOnce(
            &mut BufferedRustlsCryptoReceive<S>,
            &OpenedLongPacket<'_>,
            &mut Connection,
        ) -> Result<usize, CryptoReceiveError>,
    ) -> Result<(ReceivedLongPacket<'packet>, usize), PendingInitialTlsError> {
        if self.failed {
            return Err(PendingInitialTlsError::Failed);
        }
        if packet.kind() != V1PacketKind::Initial {
            return Err(PendingInitialTlsError::WrongSpace);
        }
        receive_tls_packet(
            packet,
            &self.keys,
            &mut self.history,
            &mut self.receive,
            &mut self.tls,
            &mut self.failed,
            feed,
        )
    }

    /// Receive a routed Handshake packet in the same TLS session that consumed
    /// Client Initial. The driver owns this connection's distinct Handshake
    /// keys, ACK history and CRYPTO storage; it must match them to the live
    /// route generation and enforce path and issued-CID policy before calling.
    /// This does not retire the Initial route or admit a new connection.
    pub fn receive_handshake<'packet, H: ReceiveWindowStorage, const ACKS: usize>(
        &mut self,
        packet: V1LongPacketMut<'packet>,
        keys: &Keys,
        history: &mut AckHistory<ACKS>,
        receive: &mut BufferedRustlsCryptoReceive<H>,
    ) -> Result<(ReceivedLongPacket<'packet>, usize), PendingInitialTlsError> {
        if self.failed {
            return Err(PendingInitialTlsError::Failed);
        }
        if packet.kind() != V1PacketKind::Handshake || receive.space() != Space::Handshake {
            return Err(PendingInitialTlsError::WrongSpace);
        }
        receive_tls_packet(
            packet,
            keys,
            history,
            receive,
            &mut self.tls,
            &mut self.failed,
            BufferedRustlsCryptoReceive::feed,
        )
    }

    /// Receive authenticated Handshake CRYPTO and ACKs on the same live TLS
    /// session. Caller enforces the same issued-CID and path policy as
    /// [Self::receive_handshake]. Duplicates do not retire data twice.
    pub fn receive_handshake_with_recovery<'packet, H: ReceiveWindowStorage, const ACKS: usize>(
        &mut self,
        packet: V1LongPacketMut<'packet>,
        (keys, history, receive): (
            &Keys,
            &mut AckHistory<ACKS>,
            &mut BufferedRustlsCryptoReceive<H>,
        ),
        flight: &mut CryptoSendFlight,
        on_acked: impl FnMut(SentCryptoLong),
        on_evidence: impl FnMut(AckEvidence),
    ) -> Result<(ReceivedLongPacket<'packet>, usize), PendingInitialTlsError> {
        if self.failed {
            return Err(PendingInitialTlsError::Failed);
        }
        if packet.kind() != V1PacketKind::Handshake || receive.space() != Space::Handshake {
            return Err(PendingInitialTlsError::WrongSpace);
        }
        receive_tls_packet(
            packet,
            keys,
            history,
            receive,
            &mut self.tls,
            &mut self.failed,
            |receive, packet, tls| {
                receive.feed_with_recovery(packet, tls, flight, on_acked, on_evidence)
            },
        )
    }

    /// Moves a healthy TLS session, its Initial keys and original context
    /// out after the owner has removed the route and released its permit.
    pub fn into_parts(self) -> Option<(Connection, Keys, T)> {
        (!self.failed).then_some((self.tls, self.keys, self.context))
    }
}

fn receive_tls_packet<'packet, S: ReceiveWindowStorage, const ACKS: usize>(
    packet: V1LongPacketMut<'packet>,
    keys: &Keys,
    history: &mut AckHistory<ACKS>,
    receive: &mut BufferedRustlsCryptoReceive<S>,
    tls: &mut Connection,
    failed: &mut bool,
    feed: impl FnOnce(
        &mut BufferedRustlsCryptoReceive<S>,
        &OpenedLongPacket<'_>,
        &mut Connection,
    ) -> Result<usize, CryptoReceiveError>,
) -> Result<(ReceivedLongPacket<'packet>, usize), PendingInitialTlsError> {
    let packet = packet
        .receive(history, &RustlsPacketOpener(&keys.remote))
        .map_err(PendingInitialTlsError::Packet)?;
    let delivered = match &packet {
        ReceivedLongPacket::New(plain) => feed(receive, plain, tls).map_err(|error| {
            *failed = true;
            PendingInitialTlsError::Receive(error)
        })?,
        ReceivedLongPacket::Duplicate | ReceivedLongPacket::TooOld => 0,
    };
    Ok((packet, delivered))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{RustlsCryptoReceive, RustlsPacketSealer, seal_v1_long};
    use crate::routing::InitialHandshakeSlots;
    use quic_lattice_model::{PacketNumber, PacketNumberWidth, V1_MIN_DATAGRAM_BYTES};
    use quic_lattice_wire::{V1LongPrefix, V1PacketKind};
    use std::sync::Arc;
    use tls_lattice::rustls::{
        ServerConfig, crypto, pki_types,
        quic::{Side, v1_initial_keys},
    };

    #[test]
    fn rejects_wrong_space_and_invalid_frames_during_startup() {
        #[cfg(feature = "tls-rustls-ring")]
        #[allow(deprecated)]
        let provider = Arc::new(crypto::ring::default_provider());
        #[cfg(all(not(feature = "tls-rustls-ring"), feature = "tls-rustls-aws-lc"))]
        let provider = Arc::new(crypto::aws_lc_rs::default_provider());
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let private = pki_types::PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let config = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], private)
            .unwrap();
        let server = RustlsServer::new(Arc::new(config));
        let client_dcid = b"initial0";
        let keys = v1_initial_keys(&provider, client_dcid, Side::Client).unwrap();
        let prefix =
            V1LongPrefix::new(V1PacketKind::Initial, client_dcid, b"client00", &[]).unwrap();

        // STREAM with a zero-length payload is structurally valid but not
        // permitted in Initial. The failure must not hand a session back.
        let mut frames = [0; 32];
        frames[..3].copy_from_slice(&[0x0a, 0x00, 0x00]);
        let mut original = [0; V1_MIN_DATAGRAM_BYTES];
        seal_v1_long(
            &prefix,
            PacketNumber::new(0).unwrap(),
            PacketNumberWidth::Two,
            &frames,
            &mut original,
            &RustlsPacketSealer(&keys.local),
        )
        .unwrap();
        let slots = InitialHandshakeSlots::new(1);
        let mut datagram = original;
        let mut bytes = [0; 4096];
        let mut bitmap = [0; 512];
        let mut handshake = RustlsCryptoReceive::handshake(&mut bytes, &mut bitmap).unwrap();
        let opened = slots
            .try_open(&mut datagram, false, &provider, |_| Some(()))
            .unwrap()
            .unwrap();
        assert!(matches!(
            opened.start_tls(&server, Vec::new(), &mut handshake),
            Err(StartInitialTlsError::WrongSpace)
        ));

        datagram = original;
        let opened = slots
            .try_open(&mut datagram, false, &provider, |_| Some(()))
            .unwrap()
            .unwrap();
        let mut initial = RustlsCryptoReceive::initial(&mut bytes, &mut bitmap).unwrap();
        assert!(matches!(
            opened.start_tls(&server, Vec::new(), &mut initial),
            Err(StartInitialTlsError::Receive(
                CryptoReceiveError::UnexpectedFrame
            ))
        ));
        datagram = original;
        assert!(
            slots
                .try_open(&mut datagram, false, &provider, |_| Some(()))
                .unwrap()
                .is_some(),
            "a rejected TLS startup must release its reserved slot"
        );
    }
}

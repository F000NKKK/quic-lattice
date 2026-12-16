use core::fmt;
use tls_lattice::rustls::{
    RustlsServer,
    quic::{Connection, Error, Space},
};

use crate::packet::{CryptoReceiveError, RustlsCryptoReceive};

use super::OpenedClientInitial;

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
    pub fn start_tls(
        self,
        server: &RustlsServer,
        transport_parameters: Vec<u8>,
        receive: &mut RustlsCryptoReceive<'_>,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{RustlsPacketSealer, seal_v1_long};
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

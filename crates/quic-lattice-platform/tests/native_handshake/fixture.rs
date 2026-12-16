//! Shared local TLS/QUIC handshake fixture; not a production connection driver.

use std::{
    alloc::Layout,
    time::{Duration, Instant},
};

use mem_materia::native::{PoolError, SlabPool};

use quic_lattice_model::LocalConnectionIds;
use quic_lattice_model::{AckAdmission, AckHistory, PacketNumber, PacketNumberWidth, VarInt};
use quic_lattice_platform::packet::{
    ReceivedLongPacket, RustlsCryptoReceive, RustlsPacketOpener, RustlsPacketSealer, seal_v1_long,
};
use quic_lattice_platform::routing::{
    InitialDatagram, InitialHandshakeSlots, InitialPath, OriginalInitialRoutes, PendingInitial,
    RoutedInitial, route_existing_v1_long,
};
use quic_lattice_wire::{LongHeaderRef, V1LongPrefix, V1PacketKind, encode_crypto};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use std::sync::Arc;
use tls_lattice::rustls::{
    ClientConfig, RootCertStore, RustlsClient, RustlsServer, ServerConfig, crypto, pki_types,
    quic::{Connection, KeyChange, Keys, Side, v1_initial_keys},
};
use transport_lattice::platform::UdpSocket;

const ORIGINAL_DCID: &[u8] = b"initial0";
const CLIENT_CID: &[u8] = b"client00";
const SERVER_CID: &[u8] = b"server00";
const FIXTURE_GENERATION: u8 = 1;

pub(super) struct Scratch {
    bytes: [[[u8; 4096]; 2]; 2],
    occupancy: [[[u8; 512]; 2]; 2],
}

impl Scratch {
    pub(super) fn new() -> Self {
        Self {
            bytes: [[[0; 4096]; 2]; 2],
            occupancy: [[[0; 512]; 2]; 2],
        }
    }
}

pub(super) fn peers<'a>(
    scratch: &'a mut Scratch,
    client_params: &[u8],
    server_params: &[u8],
) -> (Peer<'a>, Peer<'a>) {
    peers_with_alpn(scratch, client_params, server_params, b"h3")
}

pub(super) fn peers_with_alpn<'a>(
    scratch: &'a mut Scratch,
    client_params: &[u8],
    server_params: &[u8],
    alpn: &[u8],
) -> (Peer<'a>, Peer<'a>) {
    #[cfg(feature = "tls-rustls-ring")]
    #[allow(deprecated)]
    let crypto = Arc::new(crypto::ring::default_provider());
    #[cfg(all(not(feature = "tls-rustls-ring"), feature = "tls-rustls-aws-lc"))]
    let crypto = Arc::new(crypto::aws_lc_rs::default_provider());

    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = cert.der().clone();
    let key = pki_types::PrivateKeyDer::try_from(signing_key.serialize_der()).unwrap();
    let mut server_config = ServerConfig::builder_with_provider(Arc::clone(&crypto))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    server_config.alpn_protocols = vec![alpn.to_vec()];
    server_config.send_tls13_tickets = 0;
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client_config = ClientConfig::builder_with_provider(Arc::clone(&crypto))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![alpn.to_vec()];
    let client = RustlsClient::new(Arc::new(client_config), "localhost".try_into().unwrap());
    let server = RustlsServer::new(Arc::new(server_config));
    let [[ci, ch], [si, sh]] = &mut scratch.bytes;
    let [[cim, chm], [sim, shm]] = &mut scratch.occupancy;
    let client = Peer {
        tls: Some(client.start_quic_v1(client_params.to_vec()).unwrap()),
        source: CLIENT_CID,
        destination: ORIGINAL_DCID,
        initial: Level::new(
            RustlsCryptoReceive::initial(ci, cim).unwrap(),
            Some(v1_initial_keys(&crypto, ORIGINAL_DCID, Side::Client).unwrap()),
        ),
        handshake: Level::new(RustlsCryptoReceive::handshake(ch, chm).unwrap(), None),
        application: None,
        pending_initial: None,
        initial_crypto: None,
        initial_slots: None,
        original_routes: OriginalInitialRoutes::new(1, 1),
    };
    let server = Peer {
        tls: None,
        source: SERVER_CID,
        destination: CLIENT_CID,
        initial: Level::new(RustlsCryptoReceive::initial(si, sim).unwrap(), None),
        handshake: Level::new(RustlsCryptoReceive::handshake(sh, shm).unwrap(), None),
        application: None,
        pending_initial: Some((server, server_params.to_vec())),
        initial_crypto: Some(crypto),
        initial_slots: Some(InitialHandshakeSlots::new(1)),
        original_routes: OriginalInitialRoutes::new(1, 1),
    };
    (client, server)
}

struct Level<'a> {
    keys: Option<Keys>,
    packet_number: u64,
    send_offset: u64,
    history: AckHistory<8>,
    receive: RustlsCryptoReceive<'a>,
}

impl<'a> Level<'a> {
    fn new(receive: RustlsCryptoReceive<'a>, keys: Option<Keys>) -> Self {
        Self {
            keys,
            packet_number: 0,
            send_offset: 0,
            history: AckHistory::new(),
            receive,
        }
    }
}

pub(super) struct Peer<'a> {
    tls: Option<Connection>,
    pub(super) source: &'static [u8],
    destination: &'static [u8],
    initial: Level<'a>,
    handshake: Level<'a>,
    pub(super) application: Option<Keys>,
    pending_initial: Option<(RustlsServer, Vec<u8>)>,
    initial_crypto: Option<Arc<crypto::CryptoProvider>>,
    initial_slots: Option<InitialHandshakeSlots>,
    original_routes: OriginalInitialRoutes<PendingInitial<u8>>,
}

impl Peer<'_> {
    pub(super) fn tls(&self) -> &Connection {
        self.tls.as_ref().expect("TLS session has started")
    }

    pub(super) fn reordered_handshake_seen(&self) -> bool {
        self.handshake
            .history
            .ranges()
            .first()
            .is_some_and(|range| range.largest >= 1)
    }
}

pub(super) fn handshake_keys<'a>(peer: &'a Peer<'_>) -> &'a Keys {
    peer.handshake.keys.as_ref().unwrap()
}

pub(super) async fn flight(
    from: &mut Peer<'_>,
    to: &mut Peer<'_>,
    tx: &impl UdpSocket,
    rx: &impl UdpSocket,
) -> bool {
    let mut handshake = Vec::new();
    let changes = from.tls.as_mut().unwrap().write_hs(&mut handshake);
    assert!(
        !handshake.is_empty()
            || changes.is_some()
            || from.tls().is_handshaking()
            || from.application.is_some()
    );
    if !handshake.is_empty() {
        assert!(
            from.application.is_none(),
            "test disables post-handshake tickets"
        );
        let (kind, sending, receiving) = if from.handshake.keys.is_some() {
            (
                V1PacketKind::Handshake,
                &mut from.handshake,
                &mut to.handshake,
            )
        } else {
            (V1PacketKind::Initial, &mut from.initial, &mut to.initial)
        };
        let prefix = V1LongPrefix::new(kind, from.destination, from.source, &[]).unwrap();
        let sending_keys = &sending.keys.as_ref().unwrap().local;
        let reordered = kind == V1PacketKind::Handshake;
        // The AWS-LC ClientHello can exceed one datagram with hybrid key exchange.
        // Initial starts at offset zero; Handshake fragments are sent out of order.
        let chunk = if reordered {
            (handshake.len() / 2).clamp(1, 950)
        } else {
            950
        };
        let pieces = handshake.len().div_ceil(chunk);
        let pool = SlabPool::new(Layout::from_size_align(1400, 64).unwrap(), 1).unwrap();
        let mut routes = LocalConnectionIds::<_, 8>::new(1).unwrap();
        routes.register(to.source.try_into().unwrap(), ()).unwrap();
        let original_route = kind == V1PacketKind::Initial
            && from.source == CLIENT_CID
            && from.destination == ORIGINAL_DCID;
        for sequence in 0..pieces {
            let index = if reordered {
                pieces - 1 - sequence
            } else {
                sequence
            };
            let start = index * chunk;
            let data = &handshake[start..(start + chunk).min(handshake.len())];
            let mut plain = [0; 1200];
            let rest = encode_crypto(
                VarInt::new(sending.send_offset + start as u64).unwrap(),
                data,
                &mut plain,
            )
            .unwrap()
            .len();
            let frames = plain.len() - rest;
            let number = PacketNumber::new(sending.packet_number).unwrap();
            let width = PacketNumberWidth::Two;
            let mut datagram = [0; 1400];
            let data_len = if kind == V1PacketKind::Initial {
                // Initial datagrams in the fixture always reach the 1200-byte floor.
                let header = prefix.encoded_len(width, 1200).unwrap();
                1200 - header - width.bytes() - sending_keys.packet.tag_len()
            } else {
                frames
            };
            assert!(frames <= data_len);
            let len = seal_v1_long(
                &prefix,
                number,
                width,
                &plain[..data_len],
                &mut datagram,
                &RustlsPacketSealer(sending_keys),
            )
            .unwrap();
            if kind == V1PacketKind::Initial {
                assert_eq!(len, 1200);
            }
            sending.packet_number += 1;
            tx.send_to(&datagram[..len], rx.local_addr().unwrap())
                .await
                .unwrap();
            let mut lease = pool.try_acquire().unwrap();
            let base = lease.as_ref().as_ptr();
            let meta = rx.recv_from(lease.as_mut()).await.unwrap();
            let buffer = lease.as_mut();
            assert_eq!(meta.peer, tx.local_addr().unwrap());
            assert!(!meta.truncated);
            let path = InitialPath {
                local: rx.local_addr().unwrap(),
                peer: meta.peer,
            };
            let now = Instant::now();
            // The fixture knows the original Initial route until the
            // client's destination switches to the server's chosen ID.
            let (packet, tail, delivered) = if original_route && receiving.keys.is_none() {
                assert!(
                    to.tls.is_none(),
                    "server TLS must not start before seeing a Client Initial"
                );
                let (server, params) = to.pending_initial.take().unwrap();
                let RoutedInitial::New(initial) = to
                    .initial_slots
                    .as_ref()
                    .unwrap()
                    .try_route_or_open(
                        &to.original_routes,
                        &mut buffer[..meta.len],
                        InitialDatagram {
                            path,
                            now,
                            truncated: meta.truncated,
                        },
                        to.initial_crypto.as_deref().unwrap(),
                        |header| {
                            (header.destination_id() == ORIGINAL_DCID
                                && header.source_id() == CLIENT_CID
                                && header.initial_token() == Some(&[][..]))
                            .then_some(FIXTURE_GENERATION)
                        },
                    )
                    .unwrap()
                else {
                    panic!("policy admits the fixture client");
                };
                let started = initial
                    .start_tls(&server, params, &mut receiving.receive)
                    .unwrap();
                let (packet, tail, keys, pending) = started.initial.into_parts();
                to.tls = Some(started.tls);
                assert_eq!(receiving.history.record(packet.number()), AckAdmission::New);
                to.original_routes
                    .register(
                        path,
                        ORIGINAL_DCID,
                        now,
                        now + Duration::from_secs(3),
                        pending,
                    )
                    .unwrap();
                receiving.keys = Some(keys);
                (packet, tail, Some(started.delivered))
            } else {
                let (packet, remaining) = if original_route {
                    let RoutedInitial::Existing(routed) = to
                        .initial_slots
                        .as_ref()
                        .unwrap()
                        .try_route_or_open(
                            &to.original_routes,
                            &mut buffer[..meta.len],
                            InitialDatagram {
                                path,
                                now,
                                truncated: meta.truncated,
                            },
                            to.initial_crypto.as_deref().unwrap(),
                            |_| -> Option<u8> { panic!("continuation needs no new admission") },
                        )
                        .unwrap()
                    else {
                        panic!("original continuation must use the pending alias");
                    };
                    (routed.packet, routed.remaining)
                } else {
                    let routed =
                        route_existing_v1_long(&routes, &mut buffer[..meta.len], meta.truncated)
                            .unwrap()
                            .expect("datagram for the selected connection");
                    assert_eq!(routed.destination, from.destination);
                    (routed.packet, routed.remaining)
                };
                let opener = RustlsPacketOpener(&receiving.keys.as_ref().unwrap().remote);
                let ReceivedLongPacket::New(packet) =
                    packet.receive(&mut receiving.history, &opener).unwrap()
                else {
                    panic!("unexpected duplicate")
                };
                (packet, remaining, None)
            };
            assert_eq!(packet.kind(), kind);
            assert!(tail.is_empty());
            assert_eq!(packet.header().as_ptr(), base);
            assert!(matches!(pool.try_acquire(), Err(PoolError::Exhausted)));
            let ids = LongHeaderRef::parse(packet.header()).unwrap();
            assert_eq!(ids.source_id(), from.source);
            if kind == V1PacketKind::Initial && from.source == CLIENT_CID {
                assert!(ids.destination_id() == ORIGINAL_DCID || ids.destination_id() == to.source);
            } else {
                assert_eq!(ids.destination_id(), to.source);
            }
            if kind == V1PacketKind::Initial && from.source == SERVER_CID {
                // QUIC switches the client's destination to the authenticated
                // server Initial source ID for later handshake packets.
                to.destination = from.source;
            }
            let was_handshaking = to.tls.as_ref().unwrap().is_handshaking();
            let delivered = delivered.unwrap_or_else(|| {
                receiving
                    .receive
                    .feed(&packet, to.tls.as_mut().unwrap())
                    .unwrap()
            });
            if was_handshaking
                && !to.tls.as_ref().unwrap().is_handshaking()
                && to.source == SERVER_CID
                && kind == V1PacketKind::Handshake
            {
                let pending = to
                    .original_routes
                    .take_pending(path, ORIGINAL_DCID, Instant::now(), |owner| {
                        *owner.context() == FIXTURE_GENERATION
                    })
                    .unwrap();
                assert_eq!(pending.into_context(), FIXTURE_GENERATION);
            }
            if !reordered {
                assert_eq!(delivered, data.len());
            } else if start > 0 {
                assert_eq!(delivered, 0, "gap must block delivery");
            } else {
                assert_eq!(delivered, handshake.len());
            }
            drop(lease);
            assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
        }
        sending.send_offset += handshake.len() as u64;
    }
    let progressed = !handshake.is_empty() || changes.is_some();
    match changes {
        Some(KeyChange::Handshake { keys }) => assert!(from.handshake.keys.replace(keys).is_none()),
        Some(KeyChange::OneRtt { keys, .. }) => assert!(from.application.replace(keys).is_none()),
        None => {}
    }
    progressed
}

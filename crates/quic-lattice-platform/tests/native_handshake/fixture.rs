//! Shared local TLS/QUIC handshake fixture; not a production connection driver.

use std::{
    alloc::Layout,
    time::{Duration, Instant},
};

use mem_materia::native::{PoolError, SlabPool};

use quic_lattice_model::LocalConnectionIds;
use quic_lattice_model::{AckAdmission, AckHistory, PacketNumber, PacketNumberWidth, VarInt};
use quic_lattice_platform::packet::{
    ReceivedLongPacket, RustlsCryptoReceive, RustlsPacketOpener, RustlsPacketSealer,
    SentCryptoLong, seal_v1_long,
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
                // Only an authenticated Handshake packet can reach this cutover.
                let issued = <[u8; SERVER_CID.len()]>::try_from(to.source).unwrap();
                let mut live = LocalConnectionIds::new(1).unwrap();
                to.original_routes
                    .promote_to_issued(
                        path,
                        ORIGINAL_DCID,
                        Instant::now(),
                        &mut live,
                        issued,
                        |owner| *owner.context() == FIXTURE_GENERATION,
                    )
                    .unwrap();
                assert_eq!(to.original_routes.next_deadline(), None);
                let pending = live
                    .take_if(&issued, |owner| *owner.context() == FIXTURE_GENERATION)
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

struct FlightAckPeer {
    numbers: quic_lattice_model::PacketNumbers,
    flight: quic_lattice_platform::packet::CryptoSendFlight,
    path: quic_lattice_model::PathAmplification,
    server_receive: AckHistory<8>,
}

type IssuedAckRoute<'a> = dyn FnMut(
        &mut [u8],
        &mut AckHistory<8>,
        &mut quic_lattice_platform::packet::CryptoSendFlight,
        &mut dyn FnMut(SentCryptoLong),
    ) -> usize
    + 'a;

async fn receive_server_flight(
    from: &impl UdpSocket,
    to: &impl UdpSocket,
    send: &Keys,
    receive: &Keys,
    (output_queue, space): (
        &mut quic_lattice_platform::routing::PendingLongTlsQueue,
        quic_lattice_model::PacketNumberSpace,
    ),
    (tls, budget, reply, route_ack): (
        &mut Connection,
        &mut quic_lattice_model::PathAmplification,
        &mut FlightAckPeer,
        &mut IssuedAckRoute<'_>,
    ),
    probe_without_ack: bool,
) -> quic_lattice_platform::packet::CryptoSendFlight {
    use quic_lattice_model::{
        LossAssessment, LossThresholds, PacketNumberSpace, PacketNumbers, PathRecovery, ProbePhase,
        RecoveryAction, RecoveryTimers, RttEstimator,
    };
    use quic_lattice_platform::packet::{
        CryptoLongPacketError, CryptoSendFlight, TrackedCryptoLongError,
    };

    let kind = match space {
        PacketNumberSpace::Initial => V1PacketKind::Initial,
        PacketNumberSpace::Handshake => V1PacketKind::Handshake,
        PacketNumberSpace::ApplicationData => unreachable!(),
    };
    let batch = output_queue.next_batch(space).unwrap();
    let (crypto_start, crypto_len) = (batch.offset(), batch.as_bytes().len());
    let peer = to.local_addr().unwrap();
    let prefix = V1LongPrefix::new(kind, CLIENT_CID, SERVER_CID, &[]).unwrap();
    let mut ack = AckHistory::<8>::new();
    let mut numbers = PacketNumbers::new();
    let mut data = [0; 4096];
    let mut bitmap = [0; 512];
    let mut window = match kind {
        V1PacketKind::Initial => RustlsCryptoReceive::initial(&mut data, &mut bitmap),
        V1PacketKind::Handshake => RustlsCryptoReceive::handshake(&mut data, &mut bitmap),
        V1PacketKind::ZeroRtt => unreachable!(),
    }
    .unwrap();
    let block = crypto_len.div_ceil(2).clamp(1, 950);
    let mut total = 0;
    let mut sent_bytes = 0;
    let packets = crypto_len.div_ceil(block);
    let mut flight = match kind {
        V1PacketKind::Initial => CryptoSendFlight::initial(
            packets + usize::from(probe_without_ack),
            1 + usize::from(probe_without_ack),
        ),
        V1PacketKind::Handshake => CryptoSendFlight::handshake(packets, 0),
        V1PacketKind::ZeroRtt => unreachable!(),
    };
    let initial_credit = budget.remaining().unwrap();
    let mut skipped = None;
    if kind == V1PacketKind::Initial {
        let mut bytes = [0; 1200];
        let sealer = RustlsPacketSealer(&send.local);
        assert!(matches!(
            batch.seal_retry(
                (&prefix, PacketNumberWidth::Two),
                SentCryptoLong {
                    number: PacketNumber::new(0).unwrap(),
                    offset: crypto_start,
                    len: block,
                },
                (&mut flight, &mut numbers, budget),
                Duration::ZERO,
                (&mut bytes, &sealer),
            ),
            Err(TrackedCryptoLongError::Packet(
                CryptoLongPacketError::RetainedRange
            ))
        ));
        assert_eq!(bytes, [0; 1200]);
        let draft = batch
            .seal_next(
                (&prefix, PacketNumberWidth::Two),
                std::num::NonZeroUsize::new(block).unwrap(),
                (&mut flight, &mut numbers, budget),
                Duration::ZERO,
                (&mut bytes, &sealer),
            )
            .unwrap()
            .unwrap();
        assert_eq!(draft.as_bytes().len(), 1200);
        // No UDP call: cancellation must leave all bytes and credit for retry.
        #[allow(clippy::drop_non_drop)]
        drop(draft);
        assert_eq!(batch.unsent_len(), crypto_len);
        assert_eq!(budget.remaining(), Some(initial_credit));
        assert_eq!(flight.last_ack_eliciting_send(), None);
    }
    for i in 0..packets {
        let index = if kind == V1PacketKind::Initial {
            i
        } else {
            packets - 1 - i
        };
        let len = block.min(crypto_len - index * block);
        let offset = VarInt::new(crypto_start.get() + (index * block) as u64).unwrap();
        let mut bytes = [0x5a; 1200];
        let sealer = RustlsPacketSealer(&send.local);
        let batch = output_queue.next_batch(space).unwrap();
        let (receipt, sent_len) = if kind == V1PacketKind::Initial {
            let packet = batch
                .seal_next(
                    (&prefix, PacketNumberWidth::Two),
                    std::num::NonZeroUsize::new(block).unwrap(),
                    (&mut flight, &mut numbers, budget),
                    Duration::ZERO,
                    (&mut bytes, &sealer),
                )
                .unwrap()
                .unwrap();
            assert_eq!(packet.as_bytes().len(), 1200);
            let sent_len = packet.as_bytes().len();
            from.send_to(packet.as_bytes(), peer).await.unwrap();
            let receipt = packet.commit();
            assert_eq!(receipt.number.get(), 1 + i as u64);
            assert_eq!(batch.unsent_len(), crypto_len - index * block - len);
            (receipt, sent_len)
        } else {
            // Keep the reverse-order Handshake fixture to exercise buffering.
            let packet = flight
                .seal_retained(
                    &prefix,
                    PacketNumberWidth::Two,
                    (&batch.retained(), offset, len),
                    (&mut numbers, budget),
                    Duration::ZERO,
                    (&mut bytes, &sealer),
                )
                .unwrap();
            let sent_len = packet.as_bytes().len();
            from.send_to(packet.as_bytes(), peer).await.unwrap();
            (packet.commit(), sent_len)
        };
        assert_eq!((receipt.offset, receipt.len), (offset, len));
        sent_bytes += sent_len as u64;
        let mut input = [0; 1200];
        let incoming = to.recv_from(&mut input).await.unwrap();
        assert_eq!(incoming.peer, from.local_addr().unwrap());
        assert!(!incoming.truncated);
        if kind == V1PacketKind::Initial && index == 0 {
            // The sender's UDP call succeeded, but the peer intentionally
            // discards one real datagram before protection or reassembly.
            skipped = Some(receipt);
            continue;
        }
        let delivered = feed_server_crypto(
            &mut input[..incoming.len],
            (kind, receipt.number),
            receive,
            &mut ack,
            &mut window,
            tls,
        );
        if kind == V1PacketKind::Initial || index != 0 {
            assert_eq!(delivered, 0);
        }
        total += delivered;
    }
    if let Some(first) = skipped {
        // There is no first-send cursor now, but this route still owns all
        // Initial bytes until its authenticated ACKs retire the batch.
        assert!(output_queue.next_batch(space).is_none());
        let retained = output_queue.retry_batch(space, first).unwrap();
        assert_eq!(
            retained.retained().range(crypto_start, crypto_len),
            Some(retained.as_bytes())
        );
    }
    assert_eq!(budget.remaining(), Some(initial_credit - sent_bytes));
    if let Some(first) = skipped {
        let rtt = Duration::from_millis(8);
        let mut output = [0; 1200];
        let sealer = RustlsPacketSealer(&send.local);
        let (receipt, retry_at, credit_before_retry) = if probe_without_ack {
            let credit = budget.remaining().unwrap();
            let view = |flight: &CryptoSendFlight| RecoveryTimers {
                initial: flight.space_timers(None),
                ..RecoveryTimers::default()
            };
            let phase = ProbePhase::Handshake;
            let mut recovery = PathRecovery::new(RttEstimator::new(rtt), rtt);
            let timers = view(&flight);
            let deadline = recovery
                .next_deadline(timers, Duration::ZERO, phase)
                .unwrap();
            assert_eq!(deadline.action, RecoveryAction::Probe);
            let header = (&prefix, PacketNumberWidth::Two);
            assert!(
                output_queue
                    .seal_due_probe(
                        header,
                        (&mut flight, &mut numbers, budget),
                        (
                            &mut recovery,
                            timers,
                            phase,
                            deadline.at - Duration::from_millis(1)
                        ),
                        (&mut output, &sealer),
                    )
                    .unwrap()
                    .is_none()
            );
            {
                let draft = output_queue
                    .seal_due_probe(
                        header,
                        (&mut flight, &mut numbers, budget),
                        (&mut recovery, timers, phase, deadline.at),
                        (&mut output, &sealer),
                    )
                    .unwrap()
                    .expect("probe must find a retained batch after all first sends");
                assert_eq!(draft.as_bytes().len(), 1200);
            }
            assert_eq!(budget.remaining(), Some(credit));
            assert_eq!(
                recovery.next_deadline(view(&flight), deadline.at, phase),
                Some(deadline)
            );
            let probe = output_queue
                .seal_due_probe(
                    header,
                    (&mut flight, &mut numbers, budget),
                    (&mut recovery, timers, phase, deadline.at),
                    (&mut output, &sealer),
                )
                .unwrap()
                .unwrap();
            assert_eq!(probe.as_bytes().len(), 1200);
            from.send_to(probe.as_bytes(), peer).await.unwrap();
            let receipt = probe.commit();
            assert_eq!(
                recovery
                    .next_deadline(view(&flight), deadline.at, phase)
                    .unwrap()
                    .at,
                deadline.at + deadline.at * 2
            );
            assert!(
                output_queue
                    .seal_due_probe(
                        header,
                        (&mut flight, &mut numbers, budget),
                        (&mut recovery, timers, phase, deadline.at),
                        (&mut output, &sealer),
                    )
                    .unwrap()
                    .is_none()
            );
            (receipt, deadline.at, credit)
        } else {
            assert_eq!(
                relay_flight_ack(
                    from,
                    to,
                    kind,
                    receive,
                    &ack,
                    (&mut flight, budget, reply, route_ack),
                    &mut |range| assert!(output_queue.record_ack(space, range)),
                )
                .await,
                crypto_len - first.len
            );
            assert!(output_queue.retry_batch(space, first).is_some());
            let mut lost = None;
            let retry_at = Duration::from_millis(9);
            assert!(
                flight
                    .detect_losses(
                        retry_at,
                        LossThresholds::from_rtt(rtt, rtt, rtt),
                        |receipt, cause| {
                            assert_eq!(cause, LossAssessment::TimeThreshold);
                            assert!(lost.replace(receipt).is_none());
                        }
                    )
                    .is_none()
            );
            let lost = lost.expect("authenticated ACK made the first range eligible");
            assert_eq!(lost, first);
            let credit = budget.remaining().unwrap();
            let packet = output_queue
                .retry_batch(space, lost)
                .unwrap()
                .seal_retry(
                    (&prefix, PacketNumberWidth::Two),
                    lost,
                    (&mut flight, &mut numbers, budget),
                    retry_at,
                    (&mut output, &sealer),
                )
                .unwrap();
            assert_eq!(packet.as_bytes().len(), 1200);
            from.send_to(packet.as_bytes(), peer).await.unwrap();
            (packet.commit(), retry_at, credit)
        };
        assert_eq!((receipt.offset, receipt.len), (first.offset, first.len));
        assert_eq!(
            receipt.number.get(),
            1 + packets as u64 + u64::from(probe_without_ack)
        );
        assert!(output_queue.next_batch(space).is_none());
        assert_eq!(budget.remaining(), Some(credit_before_retry - 1200));
        let mut input = [0; 1200];
        let incoming = to.recv_from(&mut input).await.unwrap();
        assert_eq!(incoming.peer, from.local_addr().unwrap());
        assert!(!incoming.truncated);
        total += feed_server_crypto(
            &mut input[..incoming.len],
            (kind, receipt.number),
            receive,
            &mut ack,
            &mut window,
            tls,
        );
        assert_eq!(
            relay_flight_ack(
                from,
                to,
                kind,
                receive,
                &ack,
                (&mut flight, budget, reply, route_ack),
                &mut |range| assert!(output_queue.record_ack(space, range)),
            )
            .await,
            if probe_without_ack {
                crypto_len
            } else {
                first.len
            }
        );
        assert!(output_queue.retry_batch(space, first).is_none());
        if probe_without_ack {
            let mut original_retired = false;
            flight.detect_losses(
                retry_at,
                LossThresholds::from_rtt(rtt, rtt, rtt),
                |range, _| {
                    assert_eq!(range, first);
                    original_retired = true;
                },
            );
            assert!(original_retired);
        }
    } else {
        assert_eq!(
            relay_flight_ack(
                from,
                to,
                kind,
                receive,
                &ack,
                (&mut flight, budget, reply, route_ack),
                &mut |_| {},
            )
            .await,
            crypto_len
        );
    }
    assert_eq!(total, crypto_len);
    assert_eq!(flight.last_ack_eliciting_send(), None);
    flight
}

fn feed_server_crypto(
    input: &mut [u8],
    (kind, expected): (V1PacketKind, PacketNumber),
    receive: &Keys,
    ack: &mut AckHistory<8>,
    window: &mut RustlsCryptoReceive<'_>,
    tls: &mut Connection,
) -> usize {
    use quic_lattice_platform::packet::V1LongPacketMut;
    let base = input.as_ptr();
    let (Some(packet), remaining) =
        V1LongPacketMut::split_for_destination(input, CLIENT_CID).unwrap()
    else {
        panic!("issued client destination")
    };
    assert_eq!(packet.kind(), kind);
    assert!(remaining.is_empty());
    let ReceivedLongPacket::New(plain) = packet
        .receive(ack, &RustlsPacketOpener(&receive.remote))
        .unwrap()
    else {
        panic!("fresh packet number in its own space");
    };
    assert_eq!(plain.number(), expected);
    assert_eq!(plain.header().as_ptr(), base);
    window.feed(&plain, tls).unwrap()
}

async fn relay_flight_ack(
    from: &impl UdpSocket,
    to: &impl UdpSocket,
    kind: V1PacketKind,
    receive: &Keys,
    ack: &AckHistory<8>,
    (flight, budget, reply, route_ack): (
        &mut quic_lattice_platform::packet::CryptoSendFlight,
        &mut quic_lattice_model::PathAmplification,
        &mut FlightAckPeer,
        &mut IssuedAckRoute<'_>,
    ),
    on_acked: &mut dyn FnMut(SentCryptoLong),
) -> usize {
    use quic_lattice_platform::packet::InitialAckSender;
    use quic_lattice_wire::AckFrameEncoder;
    let peer = to.local_addr().unwrap();
    let prefix = V1LongPrefix::new(kind, SERVER_CID, CLIENT_CID, &[]).unwrap();
    let ack = AckFrameEncoder::new(ack.ranges(), VarInt::ZERO, None).unwrap();
    let mut bytes = [0; 1200];
    let sealer = RustlsPacketSealer(&receive.local);
    let state = (&mut reply.numbers, &mut reply.path);
    let packet = match kind {
        V1PacketKind::Initial => reply
            .flight
            .seal_initial_ack(
                &prefix,
                (PacketNumberWidth::Two, InitialAckSender::Client),
                &ack,
                state,
                Duration::ZERO,
                (&mut bytes, &sealer),
            )
            .unwrap(),
        V1PacketKind::Handshake => reply
            .flight
            .seal_handshake_ack(
                &prefix,
                PacketNumberWidth::Two,
                &ack,
                state,
                Duration::ZERO,
                (&mut bytes, &sealer),
            )
            .unwrap(),
        V1PacketKind::ZeroRtt => unreachable!(),
    };
    assert_eq!(packet.counts_in_flight(), kind == V1PacketKind::Initial);
    if kind == V1PacketKind::Initial {
        assert_eq!(packet.as_bytes().len(), 1200);
    }
    to.send_to(packet.as_bytes(), from.local_addr().unwrap())
        .await
        .unwrap();
    packet.commit();
    assert_eq!(reply.flight.last_ack_eliciting_send(), None);

    let mut wire = [0; 1200];
    let incoming = from.recv_from(&mut wire).await.unwrap();
    assert_eq!(incoming.peer, peer);
    assert!(!incoming.truncated);
    let accepted = route_ack(
        &mut wire[..incoming.len],
        &mut reply.server_receive,
        flight,
        on_acked,
    );
    budget.receive_attributed(incoming.len as u64);
    accepted
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingRouteCase {
    Complete,
    DriverHandoff,
    ExpiredPromotion,
    Probe,
    FrameRefusal,
    OutputBudget,
    OutputBudgetTimer,
    DriverTimer,
    DriverTimerAfterExpiry,
}

pub(super) async fn pending_initial_roundtrip(
    tx: &impl UdpSocket,
    rx: &impl UdpSocket,
    client_params: &[u8],
    server_params: &[u8],
    case: PendingRouteCase,
) {
    use quic_lattice_model::ContiguousReceiveStorage;
    use quic_lattice_platform::packet::BufferedRustlsCryptoReceive;
    use quic_lattice_platform::routing::{
        InitialAdmissionError, InitialTlsConfig, InitialTlsDatagram, InitialTlsDispatchError,
        OriginalInitialRoute, PendingInitialTlsError, PromoteInitialRouteError,
        TakeInitialRouteError,
    };

    let mut scratch = Scratch::new();
    let (mut client, mut server) = peers(&mut scratch, client_params, server_params);
    let mut hello = Vec::new();
    assert!(client.tls.as_mut().unwrap().write_hs(&mut hello).is_none());
    assert!(hello.len() >= 4);
    let chunk = hello.len().div_ceil(2).min(1000);
    let count = hello.len().div_ceil(chunk);
    let prefix = V1LongPrefix::new(V1PacketKind::Initial, ORIGINAL_DCID, CLIENT_CID, &[]).unwrap();
    let width = PacketNumberWidth::Two;
    let key = &client.initial.keys.as_ref().unwrap().local;
    let (tls_server, params) = server.pending_initial.take().unwrap();
    let provider = server.initial_crypto.as_deref().unwrap();
    let slots = server.initial_slots.as_ref().unwrap();
    let mut params = Some(params);
    let storage_pool = SlabPool::new(Layout::from_size_align(4096 + 512, 64).unwrap(), 1).unwrap();
    let probe_lease = storage_pool.try_acquire().unwrap();
    let storage_address = probe_lease.as_ref().as_ptr();
    drop(probe_lease);
    let mut routes = OriginalInitialRoutes::new(1, 1);
    let issued_id = <[u8; SERVER_CID.len()]>::try_from(SERVER_CID).unwrap();
    let mut issued = LocalConnectionIds::new(2).unwrap();
    let issued_prefix =
        V1LongPrefix::new(V1PacketKind::Initial, &issued_id, CLIENT_CID, &[]).unwrap();
    let same_generation = |owner: &u8, hint: &u8| owner == hint;
    let path = InitialPath {
        local: rx.local_addr().unwrap(),
        peer: tx.local_addr().unwrap(),
    };
    let now = Instant::now();
    let expires = now + Duration::from_secs(3);
    let mut delivered_total = 0;
    let mut admissions = 0;
    let mut admission_probe = [0; 1200];
    for (number, damage) in [(0, false), (0, false), (1, true)]
        .into_iter()
        .chain((1..count).map(|id| (id, false)))
    {
        // The first admitted packet contains the tail, so TLS must wait for offset zero.
        let start = (count - 1 - number) * chunk;
        let mut frames = [0; 1200];
        let wire_prefix = if number == 0 { &prefix } else { &issued_prefix };
        let protected = 1200 - wire_prefix.encoded_len(width, 1200).unwrap();
        let data_len = protected - width.bytes() - key.packet.tag_len();
        let data = &hello[start..(start + chunk).min(hello.len())];
        encode_crypto(VarInt::new(start as u64).unwrap(), data, &mut frames).unwrap();
        let mut datagram = [0; 1200];
        let len = seal_v1_long(
            wire_prefix,
            PacketNumber::new(number as u64).unwrap(),
            width,
            &frames[..data_len],
            &mut datagram,
            &RustlsPacketSealer(key),
        )
        .unwrap();
        assert_eq!(len, 1200);
        if damage {
            datagram[len - 1] ^= 1;
        }
        tx.send_to(&datagram, path.local).await.unwrap();
        let mut received = [0; 1400];
        let meta = rx.recv_from(&mut received).await.unwrap();
        assert_eq!(meta.peer, path.peer);
        let base = received.as_ptr();
        if admissions == 0 {
            admission_probe.copy_from_slice(&datagram);
            let metadata = InitialDatagram {
                path,
                now,
                truncated: meta.truncated,
            };
            let mut damaged = received;
            damaged[meta.len - 1] ^= 1;
            let bad = slots.receive_initial_tls(
                &mut routes,
                &mut damaged[..meta.len],
                metadata,
                provider,
                |_| Some(FIXTURE_GENERATION),
                |_| panic!("do not provision storage after failed protection"),
            );
            assert!(matches!(bad, Err(InitialTlsDispatchError::Admission(_))));
            let mut refused = received;
            assert!(matches!(
                slots.receive_initial_tls(
                    &mut routes,
                    &mut refused[..meta.len],
                    metadata,
                    provider,
                    |_| Some(FIXTURE_GENERATION),
                    |_| None,
                ),
                Ok(InitialTlsDatagram::NoSession)
            ));
            assert_eq!(
                routes.next_deadline(),
                None,
                "refusal must neither publish nor reserve"
            );
        }

        let result = if number != 0 {
            let metadata = InitialDatagram {
                path,
                now,
                truncated: meta.truncated,
            };
            let mut unrelated = received;
            let wrong_path = InitialPath {
                peer: "127.0.0.1:1".parse().unwrap(),
                ..path
            };
            assert!(matches!(
                routes.receive_issued_initial_tls(
                    &issued,
                    &mut unrelated[..meta.len],
                    InitialDatagram {
                        path: wrong_path,
                        ..metadata
                    },
                    |_, _| panic!("the wrong path must not inspect the owner")
                ),
                Ok(InitialTlsDatagram::Refused)
            ));
            assert_eq!(unrelated, received);
            assert!(matches!(
                routes.receive_issued_initial_tls(
                    &issued,
                    &mut unrelated[..meta.len],
                    metadata,
                    |_, _| false
                ),
                Ok(InitialTlsDatagram::Refused)
            ));
            assert_eq!(unrelated, received);
            assert!(matches!(
                routes.receive_issued_initial_tls(
                    &issued,
                    &mut unrelated[..meta.len],
                    InitialDatagram {
                        now: expires,
                        ..metadata
                    },
                    |_, _| panic!("expired original owner")
                ),
                Ok(InitialTlsDatagram::Expired)
            ));
            assert_eq!(unrelated, received);
            routes.receive_issued_initial_tls(
                &issued,
                &mut received[..meta.len],
                metadata,
                same_generation,
            )
        } else {
            slots.receive_initial_tls(
                &mut routes,
                &mut received[..meta.len],
                InitialDatagram {
                    path,
                    now,
                    truncated: meta.truncated,
                },
                provider,
                |header| {
                    admissions += 1;
                    assert_eq!(header.destination_id(), ORIGINAL_DCID);
                    Some(FIXTURE_GENERATION)
                },
                |owner| {
                    assert_eq!(*owner, FIXTURE_GENERATION);
                    let mut lease = storage_pool.try_acquire().unwrap();
                    assert_eq!(lease.as_ref().as_ptr(), storage_address);
                    lease.as_mut().fill(0xff);
                    let storage = ContiguousReceiveStorage::new(lease, 4096).unwrap();
                    let receive = BufferedRustlsCryptoReceive::initial_in(storage).unwrap();
                    Some(InitialTlsConfig {
                        server: &tls_server,
                        transport_parameters: params.take().unwrap(),
                        receive,
                        deadline: expires,
                    })
                },
            )
        };
        if damage {
            assert!(matches!(
                result,
                Err(InitialTlsDispatchError::Continue(
                    PendingInitialTlsError::Packet(_)
                ))
            ));
            let OriginalInitialRoute::Pending(route) = routes.lookup(path, ORIGINAL_DCID, now)
            else {
                panic!("failed packet protection must not retire the route");
            };
            assert!(route.context().tls().is_some());
            assert_eq!(route.context().history().ranges()[0].largest, 0);
            continue;
        }
        let InitialTlsDatagram::Received(received) = result.unwrap() else {
            panic!("packet must reach the pending route");
        };
        assert!(received.remaining.is_empty());
        if received.started {
            routes
                .bind_issued_initial(
                    path,
                    ORIGINAL_DCID,
                    now,
                    &mut issued,
                    issued_id,
                    |generation| Some(*generation),
                )
                .unwrap();
            assert_eq!(
                issued.lookup(&issued_id).unwrap().generation(),
                &FIXTURE_GENERATION
            );
            assert_eq!(routes.next_deadline(), Some(expires));
            assert_eq!(received.delivered, 0);
            assert!(matches!(
                routes.lookup(path, ORIGINAL_DCID, now),
                OriginalInitialRoute::Pending(_)
            ));
        }
        match received.packet {
            ReceivedLongPacket::Duplicate => {
                assert_eq!(number, 0);
                assert!(!received.started);
                assert_eq!(received.delivered, 0);
            }
            ReceivedLongPacket::New(packet) => {
                assert_eq!(packet.header().as_ptr(), base);
                delivered_total += received.delivered;
            }
            _ => panic!("unexpected retired packet number"),
        }
    }
    assert_eq!(delivered_total, hello.len());
    assert_eq!(admissions, 1, "continuations did not rerun policy");
    assert_eq!(routes.next_deadline(), Some(expires));
    let OriginalInitialRoute::Pending(pending) = routes.lookup(path, ORIGINAL_DCID, now) else {
        panic!("one caller-owned session");
    };
    assert_eq!(*pending.context().context(), FIXTURE_GENERATION);
    assert_eq!(
        pending.context().tls().unwrap().alpn_protocol(),
        Some(b"h3".as_slice())
    );
    // Issued capacity refusal must keep the original TLS state and its lease
    // while the first-Initial alias is still needed for this handshake.
    let mut full = LocalConnectionIds::new(0).unwrap();
    assert_eq!(
        routes.promote_to_issued(
            path,
            ORIGINAL_DCID,
            now,
            &mut full,
            <[u8; SERVER_CID.len()]>::try_from(SERVER_CID).unwrap(),
            |_| panic!("no issued capacity")
        ),
        Err(
            quic_lattice_platform::routing::PromoteInitialRouteError::Issued(
                quic_lattice_model::LocalConnectionIdError::Capacity,
            )
        )
    );
    assert_eq!(routes.next_deadline(), Some(expires));
    assert!(matches!(
        storage_pool.try_acquire(),
        Err(PoolError::Exhausted)
    ));
    if matches!(
        case,
        PendingRouteCase::Complete
            | PendingRouteCase::DriverHandoff
            | PendingRouteCase::ExpiredPromotion
            | PendingRouteCase::Probe
    ) {
        let mut live = LocalConnectionIds::new(1).unwrap();
        assert_eq!(
            routes.promote_issued_initial_tls(
                now,
                &mut issued,
                &mut live,
                issued_id,
                same_generation
            ),
            Err(PromoteInitialRouteError::Original(
                TakeInitialRouteError::StaleOwner
            ))
        );
        assert!(live.lookup(&issued_id).is_none());
        assert!(issued.lookup(&issued_id).is_some());
        assert_eq!(routes.next_deadline(), Some(expires));
        use quic_lattice_model::PacketNumberSpace;
        use quic_lattice_platform::routing::{LongTlsQueueProgress, PendingLongTlsQueue};
        use std::num::NonZeroUsize;

        let mut output =
            PendingLongTlsQueue::new(NonZeroUsize::MIN, NonZeroUsize::new(4096).unwrap());
        let server_handshake = {
            let OriginalInitialRoute::Pending(pending) =
                routes.lookup_mut(path, ORIGINAL_DCID, now)
            else {
                panic!("one caller-owned session");
            };
            let state = pending.context_mut();
            assert_eq!(
                state.stage_long_tls_output(&mut output).unwrap(),
                LongTlsQueueProgress::Queued
            );
            assert_eq!(
                state.stage_long_tls_output(&mut output).unwrap(),
                LongTlsQueueProgress::Backpressured
            );
            assert!(output.next_batch(PacketNumberSpace::Handshake).is_none());
            let initial = output.next_batch(PacketNumberSpace::Initial).unwrap();
            assert_eq!(initial.offset(), VarInt::ZERO);
            let Some(KeyChange::Handshake { keys }) = initial.take_key_change() else {
                panic!("server Initial flight provides Handshake keys");
            };
            assert!(state.tls().unwrap().is_handshaking());
            keys
        };
        let tls = client.tls.as_mut().unwrap();
        let server_initial = v1_initial_keys(provider, ORIGINAL_DCID, Side::Server).unwrap();
        let mut budget = quic_lattice_model::PathAmplification::unvalidated();
        // Credit the known valid Initial datagrams once; the shared budget
        // is not reset when the server switches packet number spaces.
        budget.receive_attributed(count as u64 * 1200);
        let mut initial_ack_client = FlightAckPeer {
            numbers: quic_lattice_model::PacketNumbers::new(),
            flight: quic_lattice_platform::packet::CryptoSendFlight::initial(2, 1),
            path: quic_lattice_model::PathAmplification::unvalidated(),
            server_receive: AckHistory::new(),
        };
        // The isolated ClientHello fixture sent those numbers before this
        // reply journal was created. Never reuse them for the actual ACK.
        for _ in 0..count {
            initial_ack_client.numbers.take_next().unwrap();
        }
        initial_ack_client.path.validate_address();
        let mut saved_initial_ack = Vec::new();
        let mut initial_flight = Some({
            let mut received_acks = 0u64;
            let mut route_ack =
                |wire: &mut [u8],
                 _: &mut AckHistory<8>,
                 flight: &mut CryptoSendFlight,
                 on_acked: &mut dyn FnMut(SentCryptoLong)| {
                    saved_initial_ack = wire.to_vec();
                    let metadata = InitialDatagram {
                        path,
                        now,
                        truncated: false,
                    };
                    let mut untouched = [0; 1200];
                    untouched.copy_from_slice(wire);
                    let wrong_path = InitialDatagram {
                        path: InitialPath {
                            local: path.local,
                            peer: path.local,
                        },
                        ..metadata
                    };
                    for (request, stale) in [(wrong_path, false), (metadata, true)] {
                        let result = routes
                            .receive_issued_initial_tls_with_recovery(
                                &issued,
                                &mut untouched,
                                request,
                                |owner, generation| {
                                    assert!(stale, "wrong path cannot select send history");
                                    assert!(same_generation(owner, generation));
                                    None
                                },
                                |_| panic!("unadmitted ACK"),
                                |_| panic!("unadmitted ACK"),
                            )
                            .unwrap();
                        assert!(matches!(result, InitialTlsDatagram::Refused));
                        assert_eq!(untouched.as_slice(), wire);
                    }

                    let mut accepted = 0;
                    let mut observed = 0;
                    let outcome = routes
                        .receive_issued_initial_tls_with_recovery(
                            &issued,
                            wire,
                            metadata,
                            |owner, generation| {
                                same_generation(owner, generation).then_some(&mut *flight)
                            },
                            |range| {
                                accepted += range.len;
                                on_acked(range);
                            },
                            |ack| {
                                assert!(ack.newly_acked_ack_eliciting);
                                observed += 1;
                            },
                        )
                        .unwrap();
                    assert!(matches!(outcome, InitialTlsDatagram::Received(received)
                    if !received.started && received.delivered == 0 && received.remaining.is_empty()
                        && matches!(received.packet, ReceivedLongPacket::New(_))));
                    assert_eq!(observed, 1);

                    let duplicate = routes
                        .receive_issued_initial_tls_with_recovery(
                            &issued,
                            &mut untouched,
                            metadata,
                            |owner, generation| {
                                same_generation(owner, generation).then_some(&mut *flight)
                            },
                            |_| panic!("duplicate Initial ACK cannot retire a range"),
                            |_| panic!("duplicate Initial ACK cannot report evidence"),
                        )
                        .unwrap();
                    assert!(matches!(duplicate, InitialTlsDatagram::Received(received)
                    if !received.started && received.delivered == 0
                        && matches!(received.packet, ReceivedLongPacket::Duplicate)));
                    let OriginalInitialRoute::Pending(pending) =
                        routes.lookup(path, ORIGINAL_DCID, now)
                    else {
                        panic!("ACK must not replace the Initial TLS route");
                    };
                    assert_eq!(
                        pending.context().history().ranges()[0].largest,
                        count as u64 + received_acks
                    );
                    received_acks += 1;
                    assert_eq!(routes.next_deadline(), Some(expires));
                    accepted
                };
            receive_server_flight(
                rx,
                tx,
                &server_initial,
                client.initial.keys.as_ref().unwrap(),
                (&mut output, PacketNumberSpace::Initial),
                (tls, &mut budget, &mut initial_ack_client, &mut route_ack),
                case == PendingRouteCase::Probe,
            )
            .await
        });
        let server_application = {
            let OriginalInitialRoute::Pending(pending) =
                routes.lookup_mut(path, ORIGINAL_DCID, now)
            else {
                panic!("ACK releases output without replacing the TLS route");
            };
            assert_eq!(
                pending
                    .context_mut()
                    .stage_long_tls_output(&mut output)
                    .unwrap(),
                LongTlsQueueProgress::Queued
            );
            assert!(output.next_batch(PacketNumberSpace::Initial).is_none());
            let handshake = output.next_batch(PacketNumberSpace::Handshake).unwrap();
            assert_eq!(handshake.offset(), VarInt::ZERO);
            let Some(KeyChange::OneRtt { keys, .. }) = handshake.take_key_change() else {
                panic!("server produces application keys before Handshake flight");
            };
            keys
        };
        let Some(KeyChange::Handshake {
            keys: client_handshake,
        }) = tls.write_hs(&mut Vec::new())
        else {
            panic!("client authenticates the server Initial flight");
        };
        let mut ack_client = FlightAckPeer {
            numbers: quic_lattice_model::PacketNumbers::new(),
            flight: quic_lattice_platform::packet::CryptoSendFlight::handshake(0, 0),
            path: quic_lattice_model::PathAmplification::unvalidated(),
            server_receive: AckHistory::new(),
        };
        ack_client.path.validate_address();
        let mut data = [0; 4096];
        let mut bitmap = [0; 512];
        let mut receive = RustlsCryptoReceive::handshake(&mut data, &mut bitmap).unwrap();
        use quic_lattice_platform::packet::CryptoSendFlight;
        use quic_lattice_platform::routing::{
            HandshakeReceive, HandshakeTlsDatagram, HandshakeTlsDispatchError,
            RecoveringHandshakeReceive,
        };
        let mut route_ack = |wire: &mut [u8],
                             history: &mut AckHistory<8>,
                             flight: &mut CryptoSendFlight,
                             on_acked: &mut dyn FnMut(SentCryptoLong)| {
            let metadata = InitialDatagram {
                path,
                now,
                truncated: false,
            };
            let mut denied = [0; 128];
            let length = wire.len();
            denied[..length].copy_from_slice(wire);
            let mismatch = InitialDatagram {
                path: InitialPath {
                    local: path.local,
                    peer: path.local,
                },
                ..metadata
            };
            assert!(matches!(routes.receive_issued_handshake_tls_with_recovery(
                &issued, &mut denied[..length], mismatch,
                |_, _| -> Option<RecoveringHandshakeReceive<'_, (&mut [u8], &mut [u8]), 8>> {
                    panic!("wrong path cannot select send history")
                }, |_| panic!("unadmitted ACK"), |_| panic!("unadmitted ACK"),
            ).unwrap(), HandshakeTlsDatagram::Refused));
            assert_eq!(&denied[..length], wire);
            assert!(matches!(
                    routes
                        .receive_issued_handshake_tls_with_recovery(
                            &issued,
                            &mut denied[..length],
                            metadata,
                            |owner,
                             hint|
                             -> Option<
                                RecoveringHandshakeReceive<'_, (&mut [u8], &mut [u8]), 8>,
                            > {
                                assert_eq!(
                                    (*owner, *hint),
                                    (FIXTURE_GENERATION, FIXTURE_GENERATION)
                                );
                                None
                            },
                            |_| panic!("stale generation must not apply ACK"),
                            |_| panic!("stale generation must not apply ACK"),
                        )
                        .unwrap(),
                    HandshakeTlsDatagram::Refused
                ));
            assert_eq!(&denied[..length], wire);
            let mut accepted = 0;
            let (mut selected, mut evidence) = (0, 0);
            let result = routes
                .receive_issued_handshake_tls_with_recovery(
                    &issued,
                    wire,
                    metadata,
                    |owner, hint| {
                        selected += 1;
                        same_generation(owner, hint).then_some(RecoveringHandshakeReceive {
                            receive: HandshakeReceive {
                                keys: &server_handshake,
                                history,
                                crypto: &mut receive,
                            },
                            flight,
                        })
                    },
                    |range| {
                        accepted += range.len;
                        on_acked(range);
                    },
                    |receipt| {
                        assert!(receipt.newly_acked_ack_eliciting);
                        evidence += 1;
                    },
                )
                .unwrap();
            let HandshakeTlsDatagram::Received(result) = result else {
                panic!("issued ACK route");
            };
            assert_eq!((selected, evidence, result.delivered), (1, 1, 0));
            assert!(matches!(result.packet, ReceivedLongPacket::New(_)));
            let duplicate = routes
                .receive_issued_handshake_tls_with_recovery(
                    &issued,
                    &mut denied[..length],
                    metadata,
                    |owner, hint| {
                        same_generation(owner, hint).then_some(RecoveringHandshakeReceive {
                            receive: HandshakeReceive {
                                keys: &server_handshake,
                                history,
                                crypto: &mut receive,
                            },
                            flight,
                        })
                    },
                    |_| panic!("duplicate ACK cannot retire a range"),
                    |_| panic!("duplicate ACK cannot report evidence"),
                )
                .unwrap();
            assert!(matches!(duplicate, HandshakeTlsDatagram::Received(received)
                if received.delivered == 0 && matches!(received.packet, ReceivedLongPacket::Duplicate)));
            accepted
        };
        let handshake_flight = receive_server_flight(
            rx,
            tx,
            &server_handshake,
            &client_handshake,
            (&mut output, PacketNumberSpace::Handshake),
            (tls, &mut budget, &mut ack_client, &mut route_ack),
            false,
        )
        .await;
        // The server received the client's authenticated Handshake ACK above.
        // Retiring Initial now must not consume the Handshake queue or reopen
        // Initial state when a previously authenticated datagram arrives late.
        use quic_lattice_model::{PathRecovery, RecoveryTimers, RttEstimator};
        let tick = Duration::from_millis(8);
        let mut recovery = PathRecovery::new(RttEstimator::new(tick), tick);
        let mut timers = RecoveryTimers {
            initial: initial_flight.as_ref().unwrap().space_timers(None),
            handshake: handshake_flight.space_timers(None),
            ..RecoveryTimers::default()
        };
        let handshake_timer = timers.handshake;
        let old_ack = saved_initial_ack.clone();
        let allowance = budget.remaining();
        assert!(output.retire_long_flight(&mut initial_flight, &mut timers, &mut recovery));
        assert!(initial_flight.is_none());
        assert_eq!(timers.handshake, handshake_timer);
        assert!(output.next_batch(PacketNumberSpace::Handshake).is_some());
        assert_eq!(budget.remaining(), allowance);
        let refused = routes
            .receive_issued_initial_tls_with_recovery(
                &issued,
                &mut saved_initial_ack,
                InitialDatagram {
                    path,
                    now,
                    truncated: false,
                },
                |owner, generation| {
                    assert!(same_generation(owner, generation));
                    initial_flight.as_mut()
                },
                |_| panic!("retired flight cannot receive a receipt"),
                |_| panic!("retired flight cannot receive ACK evidence"),
            )
            .unwrap();
        assert!(matches!(refused, InitialTlsDatagram::Refused));
        assert_eq!(saved_initial_ack, old_ack);
        let mut finished = Vec::new();
        let Some(KeyChange::OneRtt {
            keys: client_application,
            ..
        }) = tls.write_hs(&mut finished)
        else {
            panic!("client produces application keys after authenticating the server");
        };
        assert!(!finished.is_empty());

        let prefix =
            V1LongPrefix::new(V1PacketKind::Handshake, &issued_id, CLIENT_CID, &[]).unwrap();
        let mut frames = [0; 1024];
        let remaining = encode_crypto(VarInt::new(0).unwrap(), &finished, &mut frames)
            .unwrap()
            .len();
        let frame_len = frames.len() - remaining;
        let mut datagram = [0; 1200];
        let len = seal_v1_long(
            &prefix,
            ack_client.numbers.take_next().unwrap(),
            width,
            &frames[..frame_len],
            &mut datagram,
            &RustlsPacketSealer(&client_handshake.local),
        )
        .unwrap();
        let mut history = ack_client.server_receive;
        let empty = LocalConnectionIds::new(0).unwrap();
        for (path_override, stamp, have_route, expected) in [
            (
                InitialPath {
                    local: path.local,
                    peer: path.local,
                },
                now,
                true,
                "refused",
            ),
            (path, expires, true, "expired"),
            (path, now, false, "refused"),
        ] {
            let mut wire = datagram;
            let result = routes
                .receive_issued_handshake_tls(
                    if have_route { &issued } else { &empty },
                    &mut wire[..len],
                    InitialDatagram {
                        path: path_override,
                        now: stamp,
                        truncated: false,
                    },
                    |_, _| -> Option<HandshakeReceive<'_, (&mut [u8], &mut [u8]), 8>> {
                        panic!("inadmissible datagram must not request keys or buffers")
                    },
                )
                .unwrap();
            assert!(matches!(
                (expected, result),
                ("expired", HandshakeTlsDatagram::Expired)
                    | ("refused", HandshakeTlsDatagram::Refused)
            ));
            assert_eq!(wire[..len], datagram[..len]);
        }
        let mut truncated = datagram;
        assert!(matches!(
            routes.receive_issued_handshake_tls(
                &issued,
                &mut truncated[..len],
                InitialDatagram {
                    path,
                    now,
                    truncated: true
                },
                |_, _| -> Option<HandshakeReceive<'_, (&mut [u8], &mut [u8]), 8>> {
                    panic!("truncated datagram must not request keys")
                },
            ),
            Err(HandshakeTlsDispatchError::Framing(_))
        ));
        assert_eq!(truncated[..len], datagram[..len]);

        let mut stale = datagram;
        assert!(matches!(
            routes
                .receive_issued_handshake_tls(
                    &issued,
                    &mut stale[..len],
                    InitialDatagram {
                        path,
                        now,
                        truncated: false
                    },
                    |owner, hint| -> Option<HandshakeReceive<'_, (&mut [u8], &mut [u8]), 8>> {
                        assert_eq!((*owner, *hint), (FIXTURE_GENERATION, FIXTURE_GENERATION));
                        None
                    },
                )
                .unwrap(),
            HandshakeTlsDatagram::Refused
        ));
        assert_eq!(stale[..len], datagram[..len]);

        for (wrong_space, tamper, expected_delivered) in [
            (true, false, 0),
            (false, true, 0),
            (false, false, finished.len()),
            (false, false, 0),
        ] {
            let mut wire = datagram;
            if tamper {
                wire[len - 1] ^= 1;
            }
            tx.send_to(&wire[..len], path.local).await.unwrap();
            let mut buf = [0; 1200];
            let base = buf.as_ptr();
            let meta = rx.recv_from(&mut buf).await.unwrap();
            assert_eq!(meta.peer, path.peer);
            let result = routes.receive_issued_handshake_tls(
                &issued,
                &mut buf[..meta.len],
                InitialDatagram {
                    path,
                    now,
                    truncated: meta.truncated,
                },
                |owner, hint| {
                    same_generation(owner, hint).then_some(HandshakeReceive {
                        keys: &server_handshake,
                        history: &mut history,
                        crypto: if wrong_space {
                            &mut server.initial.receive
                        } else {
                            &mut receive
                        },
                    })
                },
            );
            let OriginalInitialRoute::Pending(pending) = routes.lookup(path, ORIGINAL_DCID, now)
            else {
                panic!("Handshake uses the same original owner");
            };
            let state = pending.context();
            if wrong_space {
                assert!(matches!(
                    result,
                    Err(HandshakeTlsDispatchError::Continue(
                        PendingInitialTlsError::WrongSpace
                    ))
                ));
                assert_eq!(buf[..len], datagram[..len]);
                assert_eq!(
                    history.ranges(),
                    [quic_lattice_model::AckRange {
                        smallest: 0,
                        largest: 0
                    }]
                );
                assert!(state.tls().unwrap().is_handshaking());
                continue;
            }
            if tamper {
                assert!(matches!(
                    result,
                    Err(HandshakeTlsDispatchError::Continue(
                        PendingInitialTlsError::Packet(_)
                    ))
                ));
                assert_eq!(
                    history.ranges(),
                    [quic_lattice_model::AckRange {
                        smallest: 0,
                        largest: 0
                    }]
                );
                assert!(state.tls().unwrap().is_handshaking());
                continue;
            }
            let HandshakeTlsDatagram::Received(received) = result.unwrap() else {
                panic!("known issued CID");
            };
            assert!(received.remaining.is_empty());
            let (packet, delivered) = (received.packet, received.delivered);
            assert_eq!(delivered, expected_delivered);
            if let ReceivedLongPacket::New(plain) = packet {
                assert_eq!(plain.header().as_ptr(), base);
                assert!(delivered > 0);
            } else {
                assert!(matches!(packet, ReceivedLongPacket::Duplicate));
            }
            assert!(!state.tls().unwrap().is_handshaking());
            assert_eq!(
                history.ranges(),
                [quic_lattice_model::AckRange {
                    smallest: 0,
                    largest: 1
                }]
            );
            assert_eq!(
                state.history().ranges()[0].largest,
                count as u64 + u64::from(case != PendingRouteCase::Probe)
            );
        }
        let secondary_id = [0xa7; SERVER_CID.len()];
        routes
            .bind_issued_initial(
                path,
                ORIGINAL_DCID,
                now,
                &mut issued,
                secondary_id,
                |generation| Some(*generation),
            )
            .unwrap();
        if case == PendingRouteCase::ExpiredPromotion {
            assert_eq!(
                routes.promote_issued_initial_tls(
                    expires,
                    &mut issued,
                    &mut live,
                    issued_id,
                    |_, _| panic!("the expired route must not reach owner selection"),
                ),
                Err(PromoteInitialRouteError::Original(
                    TakeInitialRouteError::Expired
                ))
            );
            assert_eq!(routes.next_deadline(), Some(expires));
            assert!(issued.lookup(&issued_id).is_some());
            assert!(issued.lookup(&secondary_id).is_some());
            assert!(live.lookup(&issued_id).is_none());
            assert!(matches!(
                storage_pool.try_acquire(),
                Err(PoolError::Exhausted)
            ));
            assert_eq!(
                routes.evict_expired_issued(expires, &mut issued, same_generation),
                (1, 2)
            );
            assert_eq!(
                routes.evict_expired_issued(expires, &mut issued, same_generation),
                (0, 0)
            );
            assert_eq!(routes.next_deadline(), None);
            assert!(issued.lookup(&issued_id).is_none());
            assert!(issued.lookup(&secondary_id).is_none());
            assert_eq!(
                storage_pool.try_acquire().unwrap().as_ref().as_ptr(),
                storage_address
            );
            assert!(
                slots
                    .try_open(&mut admission_probe, false, provider, |_| Some(()))
                    .unwrap()
                    .is_some()
            );
            assert_eq!(
                routes.promote_issued_initial_tls(
                    expires,
                    &mut issued,
                    &mut live,
                    issued_id,
                    same_generation
                ),
                Err(PromoteInitialRouteError::Original(
                    TakeInitialRouteError::Missing
                ))
            );
            assert!(live.lookup(&issued_id).is_none());
            return;
        }
        if case == PendingRouteCase::DriverHandoff {
            let conversions = std::cell::Cell::new(0);
            let application = std::cell::RefCell::new(Some(server_application));
            let take_live =
                |owner: quic_lattice_platform::routing::BufferedPendingInitialTls<_, u8>| {
                    conversions.set(conversions.get() + 1);
                    // The driver retains TLS but no longer needs Initial reassembly storage.
                    let (tls, _, generation) = owner.into_parts().unwrap();
                    (
                        generation,
                        tls,
                        application.borrow_mut().take().unwrap(),
                        path.peer,
                        AckHistory::<4>::new(),
                        quic_lattice_platform::packet::RetainedPeerReceiveSlot::new(),
                    )
                };
            let mut denied = LocalConnectionIds::new(0).unwrap();
            assert!(matches!(
                routes.promote_issued_initial_tls_into(
                    now,
                    &mut issued,
                    &mut denied,
                    issued_id,
                    same_generation,
                    take_live
                ),
                Err(PromoteInitialRouteError::Issued(
                    quic_lattice_model::LocalConnectionIdError::Capacity
                ))
            ));
            let mut established = LocalConnectionIds::new(1).unwrap();
            assert_eq!(
                routes.promote_issued_initial_tls_into(
                    now,
                    &mut issued,
                    &mut established,
                    issued_id,
                    |_, _| false,
                    take_live
                ),
                Err(PromoteInitialRouteError::Original(
                    TakeInitialRouteError::StaleOwner
                ))
            );
            assert_eq!(conversions.get(), 0);
            assert!(issued.lookup(&secondary_id).is_some());
            assert!(matches!(
                storage_pool.try_acquire(),
                Err(PoolError::Exhausted)
            ));
            routes
                .promote_issued_initial_tls_into(
                    now,
                    &mut issued,
                    &mut established,
                    issued_id,
                    same_generation,
                    take_live,
                )
                .unwrap();
            assert_eq!(conversions.get(), 1);
            assert_eq!(routes.next_deadline(), None);
            assert!(issued.lookup(&issued_id).is_none());
            assert!(issued.lookup(&secondary_id).is_none());
            let (generation, live_tls, _, _, _, _) = established.lookup(&issued_id).unwrap();
            assert_eq!(*generation, FIXTURE_GENERATION);
            assert!(!live_tls.is_handshaking());
            assert_eq!(live_tls.alpn_protocol(), Some(b"h3".as_slice()));
            assert_eq!(
                storage_pool.try_acquire().unwrap().as_ref().as_ptr(),
                storage_address
            );
            assert!(
                slots
                    .try_open(&mut admission_probe, false, provider, |_| Some(()))
                    .unwrap()
                    .is_some()
            );

            use async_lattice::io::OwnedBuffer;
            use quic_lattice_platform::packet::{
                OwnedShortAdmission, ShortHeader, seal_v1_short_in_place,
            };
            use quic_lattice_platform::routing::{
                ShortReceiveContext, receive_routed_v1_short_owned_mut,
            };
            let stream_pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
            let stream_address = stream_pool.try_acquire().unwrap().as_ref().as_ptr();
            let authenticated_parameters = tls.quic_transport_parameters().unwrap();
            assert_eq!(authenticated_parameters, server_params);
            let advertised =
                quic_lattice_wire::decode_initial_credit(authenticated_parameters).unwrap();
            let mut openings = quic_lattice_model::StreamOpening::new(
                quic_lattice_model::EndpointRole::Client,
                quic_lattice_model::Direction::Bidirectional,
                advertised.streams_bidi,
            )
            .unwrap();
            let mut uni_openings = quic_lattice_model::StreamOpening::new(
                quic_lattice_model::EndpointRole::Client,
                quic_lattice_model::Direction::Unidirectional,
                advertised.streams_uni,
            )
            .unwrap();
            let id = quic_lattice_model::StreamId::new(0).unwrap();
            let mut receive =
                quic_lattice_model::BufferedConnectionReceive::new(advertised.max_data, 2);
            let mut termination = quic_lattice_model::ConnectionTermination::Open;
            let header =
                ShortHeader::new(&issued_id, PacketNumberWidth::Two, false, false).unwrap();
            let frames = [
                b"\x0f\x00\x02\x01s".as_slice(),
                b"\x0a\x00\x02dn".as_slice(),
            ];
            let start = header.payload_offset();
            let mut wires = [[0; 128]; 2];
            let mut lengths = [0; 2];
            for (index, frame) in frames.iter().enumerate() {
                let wire = &mut wires[index];
                wire[start..start + frame.len()].copy_from_slice(frame);
                lengths[index] = seal_v1_short_in_place(
                    &header,
                    PacketNumber::new(index as u64).unwrap(),
                    frame.len(),
                    wire,
                    &RustlsPacketSealer(&client_application.local),
                )
                .unwrap();
            }
            for (index, permit, duplicate) in [
                (0, false, false),
                (0, true, false),
                (0, true, true),
                (1, true, false),
            ] {
                let number = PacketNumber::new(index as u64).unwrap();
                let wire = &wires[index];
                let length = lengths[index];
                tx.send_to(&wire[..length], path.local).await.unwrap();
                let mut lease = storage_pool.try_acquire().unwrap();
                assert_eq!(lease.as_ref().as_ptr(), storage_address);
                let meta = rx.recv_from(lease.as_mut()).await.unwrap();
                let mut datagram = OwnedBuffer::new(lease);
                datagram.retain(0..meta.len).unwrap();
                let admitted = receive_routed_v1_short_owned_mut(
                    &mut established,
                    datagram,
                    meta.truncated,
                    |route| {
                        (permit && route.5.can_admit() && meta.peer == route.3).then_some(
                            ShortReceiveContext {
                                history: &mut route.4,
                                expected_phase: false,
                                protection: &route.2.remote,
                            },
                        )
                    },
                )
                .unwrap();
                if !permit {
                    assert!(admitted.is_none());
                    assert!(
                        established
                            .lookup(&issued_id)
                            .unwrap()
                            .4
                            .ranges()
                            .is_empty()
                    );
                    assert_eq!(
                        storage_pool.try_acquire().unwrap().as_ref().as_ptr(),
                        storage_address
                    );
                    continue;
                }
                let admitted = admitted.expect("datagram selects the authenticated route");
                assert_eq!(admitted.route.0, FIXTURE_GENERATION);
                assert_eq!(admitted.route.4.ranges()[0].largest, number.get());
                match admitted.admission {
                    OwnedShortAdmission::New(packet) if !duplicate => {
                        assert_eq!(packet.number(), number);
                        assert_eq!(
                            packet.payload().as_ptr(),
                            storage_address.wrapping_add(header.payload_offset()),
                        );
                        let dispatch = packet
                            .dispatch_termination(
                                &mut termination,
                                Duration::ZERO,
                                Duration::from_secs(1),
                            )
                            .unwrap();
                        let mut progress = dispatch.into_retained_peer_receive().unwrap();
                        let acquire = |incoming| {
                            assert_eq!(incoming, id);
                            assert_eq!(index, 0, "registered stream keeps its buffer");
                            let lease = stream_pool.try_acquire().unwrap();
                            assert_eq!(lease.as_ref().as_ptr(), stream_address);
                            ContiguousReceiveStorage::new(lease, 8)
                        };
                        let new_bytes;
                        if receive.stream(id).is_none() {
                            assert_eq!(openings.opened_count(), VarInt::ZERO);
                            // The verified stream is retried in the same dispatch if
                            // local storage is momentarily held by another owner.
                            let occupied = stream_pool.try_acquire().unwrap();
                            assert!(matches!(
                                progress.apply(
                                    &mut receive,
                                    quic_lattice_model::EndpointRole::Server,
                                    advertised,
                                    &mut openings,
                                    &mut uni_openings,
                                    |incoming| {
                                        assert_eq!(incoming, id);
                                        stream_pool.try_acquire().ok().and_then(|lease| {
                                            ContiguousReceiveStorage::new(lease, 8)
                                        })
                                    },
                                ),
                                Err(quic_lattice_platform::packet::ShortPeerReceiveError::Registration(
                                    quic_lattice_model::PeerReceiveRegistrationError::Receive(
                                        quic_lattice_model::ConnectionReceiveError::Capacity
                                    )
                                ))
                            ));
                            assert!(receive.stream(id).is_none());
                            assert_eq!(openings.opened_count(), VarInt::ZERO);
                            assert_eq!(receive.used(), VarInt::ZERO);
                            assert!(admitted.route.5.try_park(progress).is_ok());
                            assert!(!admitted.route.5.can_admit());
                            assert!(matches!(
                                storage_pool.try_acquire(),
                                Err(PoolError::Exhausted)
                            ));

                            // Read another encrypted packet using a separate receive
                            // buffer. This blocked route must not advance ACK history.
                            tx.send_to(&wires[1][..lengths[1]], path.local)
                                .await
                                .unwrap();
                            let mut incoming = [0; 128];
                            let meta = rx.recv_from(&mut incoming).await.unwrap();
                            let mut rejected = OwnedBuffer::new(incoming);
                            rejected.retain(0..meta.len).unwrap();
                            assert!(
                                receive_routed_v1_short_owned_mut(
                                    &mut established,
                                    rejected,
                                    meta.truncated,
                                    |route| {
                                        (route.5.can_admit() && meta.peer == route.3).then_some(
                                            ShortReceiveContext {
                                                history: &mut route.4,
                                                expected_phase: false,
                                                protection: &route.2.remote,
                                            },
                                        )
                                    },
                                )
                                .unwrap()
                                .is_none()
                            );
                            let route = established.lookup_mut(&issued_id).unwrap();
                            assert_eq!(route.4.ranges()[0].largest, 0);
                            assert_eq!(route.5.pending_mut().unwrap().packet().number(), number);
                            drop(occupied);
                            new_bytes = route
                                .5
                                .pending_mut()
                                .unwrap()
                                .apply(
                                    &mut receive,
                                    quic_lattice_model::EndpointRole::Server,
                                    advertised,
                                    &mut openings,
                                    &mut uni_openings,
                                    acquire,
                                )
                                .unwrap();
                            assert!(!route.5.can_admit());
                            progress = route.5.take().unwrap();
                            assert!(route.5.can_admit());
                        } else {
                            new_bytes = progress
                                .apply(
                                    &mut receive,
                                    quic_lattice_model::EndpointRole::Server,
                                    advertised,
                                    &mut openings,
                                    &mut uni_openings,
                                    acquire,
                                )
                                .unwrap();
                        }
                        assert!(matches!(
                            stream_pool.try_acquire(),
                            Err(PoolError::Exhausted)
                        ));
                        assert_eq!(openings.opened_count(), VarInt::new(1).unwrap());
                        assert_eq!(new_bytes, index + 1);
                        let stream = receive.stream(id).unwrap();
                        assert_eq!(stream.final_size(), VarInt::new(3));
                        assert!(!stream.is_finished());
                        if index == 0 {
                            assert!(
                                stream.front().is_empty(),
                                "FIN cannot make missing prefix readable"
                            );
                            let mut bytes = [0xff; 3];
                            assert_eq!(
                                receive.read_into(id, &mut bytes),
                                Ok(quic_lattice_model::StreamRead::Pending)
                            );
                            assert_eq!(bytes, [0xff; 3]);
                        } else {
                            assert_eq!(stream.front(), b"dns");
                        }
                        assert!(!receive.release_terminal_storage(id));
                        assert!(matches!(
                            storage_pool.try_acquire(),
                            Err(PoolError::Exhausted)
                        ));
                        assert!(progress.is_complete());
                        let progress = established
                            .lookup_mut(&issued_id)
                            .unwrap()
                            .5
                            .try_park(progress)
                            .expect_err("a completed cursor must not block route admission");
                        let original = progress.into_packet();
                        assert_eq!(original.number(), number);
                        assert_eq!(
                            original.payload().as_ptr(),
                            storage_address.wrapping_add(header.payload_offset()),
                        );
                    }
                    OwnedShortAdmission::Duplicate if duplicate => {}
                    other => panic!("unexpected admission: {other:?}"),
                }
                assert_eq!(
                    storage_pool.try_acquire().unwrap().as_ref().as_ptr(),
                    storage_address
                );
            }
            assert_eq!(receive.used(), VarInt::new(3).unwrap());
            let mut bytes = [0xff; 4];
            for index in 0..3 {
                assert_eq!(
                    receive.read_into(id, &mut bytes[index..index + 1]),
                    Ok(quic_lattice_model::StreamRead::Data(
                        core::num::NonZeroUsize::MIN
                    )),
                );
            }
            assert_eq!(bytes, *b"dns\xff");
            assert_eq!(
                receive.read_into(id, &mut bytes),
                Ok(quic_lattice_model::StreamRead::Finished)
            );
            assert_eq!(receive.used(), VarInt::new(3).unwrap());
            assert!(matches!(
                stream_pool.try_acquire(),
                Err(PoolError::Exhausted)
            ));
            assert!(receive.release_terminal_storage(id));
            let other = quic_lattice_model::StreamId::new(4).unwrap();
            // The new stream and the original stream's valid late FIN arrive on
            // the same authenticated route with fresh packet numbers.
            for (pn, frame) in [(2, b"\x0b\x04\x02ok".as_slice()), (3, frames[0])] {
                let mut wire = [0; 128];
                wire[start..start + frame.len()].copy_from_slice(frame);
                let length = seal_v1_short_in_place(
                    &header,
                    PacketNumber::new(pn).unwrap(),
                    frame.len(),
                    &mut wire,
                    &RustlsPacketSealer(&client_application.local),
                )
                .unwrap();
                tx.send_to(&wire[..length], path.local).await.unwrap();
                let mut lease = storage_pool.try_acquire().unwrap();
                let meta = rx.recv_from(lease.as_mut()).await.unwrap();
                let mut datagram = OwnedBuffer::new(lease);
                datagram.retain(0..meta.len).unwrap();
                let admitted = receive_routed_v1_short_owned_mut(
                    &mut established,
                    datagram,
                    meta.truncated,
                    |route| {
                        (meta.peer == route.3).then_some(ShortReceiveContext {
                            history: &mut route.4,
                            expected_phase: false,
                            protection: &route.2.remote,
                        })
                    },
                )
                .unwrap()
                .unwrap();
                let OwnedShortAdmission::New(packet) = admitted.admission else {
                    panic!("fresh packet on live route");
                };
                let dispatch = packet
                    .dispatch_termination(&mut termination, Duration::ZERO, Duration::from_secs(1))
                    .unwrap();
                if pn == 2 {
                    let lease = stream_pool.try_acquire().unwrap();
                    assert_eq!(lease.as_ref().as_ptr(), stream_address);
                    receive
                        .register_peer_storage(
                            other,
                            ContiguousReceiveStorage::new(lease, 8).unwrap(),
                            quic_lattice_model::EndpointRole::Server,
                            advertised,
                            &mut openings,
                        )
                        .unwrap();
                }
                assert_eq!(
                    dispatch.apply_receive_frames(&mut receive).unwrap(),
                    if pn == 2 { 2 } else { 0 }
                );
            }
            assert_eq!(openings.opened_count(), VarInt::new(2).unwrap());
            assert_eq!(receive.used(), VarInt::new(5).unwrap());
            assert_eq!(
                receive.read_into(id, &mut bytes),
                Ok(quic_lattice_model::StreamRead::Finished)
            );
            assert_eq!(receive.stream(other).unwrap().front(), b"ok");
            assert!(!receive.release_terminal_storage(other));
            drop(receive);
            assert_eq!(
                stream_pool.try_acquire().unwrap().as_ref().as_ptr(),
                stream_address
            );
            return;
        }
        let mut unavailable = LocalConnectionIds::new(0).unwrap();
        assert_eq!(
            routes.promote_issued_initial_tls(
                now,
                &mut issued,
                &mut unavailable,
                issued_id,
                |_, _| panic!("live capacity is checked before transfer")
            ),
            Err(PromoteInitialRouteError::Issued(
                quic_lattice_model::LocalConnectionIdError::Capacity
            ))
        );
        assert_eq!(
            routes.promote_issued_initial_tls(now, &mut issued, &mut live, issued_id, |_, _| false),
            Err(PromoteInitialRouteError::Original(
                TakeInitialRouteError::StaleOwner
            ))
        );
        assert_eq!(routes.next_deadline(), Some(expires));
        assert!(issued.lookup(&issued_id).is_some());
        assert!(issued.lookup(&secondary_id).is_some());
        assert!(live.lookup(&issued_id).is_none());
        assert!(matches!(
            slots.try_open(&mut admission_probe, false, provider, |_| Some(())),
            Err(InitialAdmissionError::Capacity(_))
        ));
        routes
            .promote_issued_initial_tls(now, &mut issued, &mut live, issued_id, same_generation)
            .unwrap();
        assert_eq!(routes.next_deadline(), None);
        assert!(issued.lookup(&issued_id).is_none());
        assert!(issued.lookup(&secondary_id).is_none());
        assert!(matches!(
            storage_pool.try_acquire(),
            Err(PoolError::Exhausted)
        ));
        let replacement = slots
            .try_open(&mut admission_probe, false, provider, |_| Some(()))
            .unwrap()
            .expect("handoff returned the handshake permit while live TLS is still indexed");
        drop(replacement);
        let active = live
            .take_if(&issued_id, |owner| *owner.context() == FIXTURE_GENERATION)
            .unwrap();
        let (tls, _, owner) = active.into_parts().unwrap();
        assert_eq!(owner, FIXTURE_GENERATION);
        assert!(!tls.is_handshaking());
        assert_eq!(tls.alpn_protocol(), Some(b"h3".as_slice()));
        assert_eq!(
            storage_pool.try_acquire().unwrap().as_ref().as_ptr(),
            storage_address
        );
        return;
    }
    if matches!(
        case,
        PendingRouteCase::OutputBudget
            | PendingRouteCase::OutputBudgetTimer
            | PendingRouteCase::DriverTimer
            | PendingRouteCase::DriverTimerAfterExpiry
    ) {
        use quic_lattice_platform::routing::PendingLongTlsOutputError;
        let driver_timer = matches!(
            case,
            PendingRouteCase::DriverTimer | PendingRouteCase::DriverTimerAfterExpiry
        );
        if !driver_timer {
            let OriginalInitialRoute::Pending(pending) =
                routes.lookup_mut(path, ORIGINAL_DCID, now)
            else {
                panic!("registered route after the verified ClientHello");
            };
            let session = pending.context_mut();
            let original_history = session.history().ranges().to_vec();
            assert!(matches!(
                session.drain_long_tls_output(1),
                Err(PendingLongTlsOutputError::RetentionBudget)
            ));
            assert!(session.tls().is_none());
            assert_eq!(session.history().ranges(), original_history);
            assert!(matches!(
                session.drain_long_tls_output(4096),
                Err(PendingLongTlsOutputError::Failed)
            ));
            assert!(matches!(
                storage_pool.try_acquire(),
                Err(PoolError::Exhausted)
            ));
        }
        use async_lattice::runtime::timer::Clock;
        use quic_lattice_platform::routing::{InitialDriverWait, InitialWait};

        use std::{
            cell::Cell,
            future::{Future, poll_fn},
            task::Poll,
        };

        struct Deadline(std::sync::Mutex<(Instant, bool)>);
        impl Clock for Deadline {
            fn now(&self) -> Instant {
                self.0.lock().unwrap().0
            }

            async fn sleep_until(&self, deadline: Instant) {
                assert!(self.now() < deadline);
                poll_fn(|cx| {
                    let mut state = self.0.lock().unwrap();
                    if std::mem::take(&mut state.1) {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    } else {
                        state.0 = deadline;
                        Poll::Ready(())
                    }
                })
                .await;
            }
        }

        let delayed = case != PendingRouteCase::OutputBudget;
        let clock = Deadline(std::sync::Mutex::new((
            if delayed { now } else { expires },
            delayed,
        )));
        let polls = Cell::new(0);
        let mut bytes = [0; 32];
        {
            let mut socket_receive = std::pin::pin!(rx.recv_from(&mut bytes));
            let mut receive = std::pin::pin!(poll_fn(|cx| {
                polls.set(polls.get() + 1);
                socket_receive.as_mut().poll(cx)
            }));
            if driver_timer {
                let probe = expires - Duration::from_secs(1);
                assert!(matches!(
                    routes
                        .wait_for_receive_or_driver_deadline(
                            &clock,
                            receive.as_mut(),
                            &mut issued,
                            Some(probe),
                            |_, _| panic!("earlier driver timer must not prune pending owners"),
                        )
                        .await,
                    InitialDriverWait::Timer {
                        expired_originals: 0,
                        removed_hints: 0,
                        driver_due: true
                    }
                ));
                assert_eq!(clock.now(), probe);
                assert_eq!(
                    polls.get(),
                    1,
                    "socket was parked before the driver timer fired"
                );
                assert_eq!(routes.next_deadline(), Some(expires));
                assert!(issued.lookup(&issued_id).is_some());
                assert!(matches!(
                    storage_pool.try_acquire(),
                    Err(PoolError::Exhausted)
                ));
                let OriginalInitialRoute::Pending(owner) =
                    routes.lookup(path, ORIGINAL_DCID, probe)
                else {
                    panic!("driver deadline prematurely retired original alias");
                };
                assert!(
                    owner
                        .context()
                        .tls()
                        .is_some_and(|tls| tls.is_handshaking())
                );
                let tied = case == PendingRouteCase::DriverTimer;
                let driver = if tied {
                    expires
                } else {
                    expires + Duration::from_secs(1)
                };
                assert!(matches!(
                    routes
                        .wait_for_receive_or_driver_deadline(
                            &clock,
                            receive.as_mut(),
                            &mut issued,
                            Some(driver),
                            same_generation,
                        )
                        .await,
                    InitialDriverWait::Timer {
                        expired_originals: 1,
                        removed_hints: 1,
                        driver_due
                    } if driver_due == tied
                ));
            } else {
                assert!(matches!(
                    routes
                        .wait_for_receive_with_issued(
                            &clock,
                            receive.as_mut(),
                            &mut issued,
                            same_generation
                        )
                        .await,
                    InitialWait::Expired(1)
                ));
            }
            assert_eq!(polls.get(), usize::from(delayed));
            assert_eq!(clock.now(), expires);
            assert!(issued.lookup(&issued_id).is_none());
            assert_eq!(routes.next_deadline(), None);
            assert_eq!(
                storage_pool.try_acquire().unwrap().as_ref().as_ptr(),
                storage_address
            );
            tx.send_to(b"after deadline", path.local).await.unwrap();
            let result = if driver_timer {
                let InitialDriverWait::Received(result) = routes
                    .wait_for_receive_or_driver_deadline(
                        &clock,
                        receive.as_mut(),
                        &mut issued,
                        None,
                        |_, _| panic!("no hint scan for ordinary receive"),
                    )
                    .await
                else {
                    panic!("same receive must finish after both timers");
                };
                result
            } else {
                let InitialWait::Received(result) = routes
                    .wait_for_receive_with_issued(&clock, receive.as_mut(), &mut issued, |_, _| {
                        panic!("no hint scan for ordinary receive")
                    })
                    .await
                else {
                    panic!("same receive must finish after timeout")
                };
                result
            };
            let received = result.unwrap();
            assert_eq!(received.peer, path.peer);
            assert_eq!(received.len, b"after deadline".len());
            assert!(!received.truncated);
        }
        assert_eq!(&bytes[..b"after deadline".len()], b"after deadline");
        return;
    }
    let fresh_hint = issued.lookup(&issued_id).unwrap().clone();
    assert_eq!(
        routes.prune_issued_initials(now, &mut issued, |owner, hint| owner == hint),
        0
    );
    assert_eq!(
        routes.prune_issued_initials(now, &mut issued, |owner, hint| *owner + 1 == *hint),
        1,
        "an alias must not survive reuse of the original path and CID with a new generation"
    );
    issued.register(issued_id, fresh_hint.clone()).unwrap();
    // A verified, illegal frame fails this session rather than becoming
    // normal packet loss. Even a formerly valid packet cannot resume it.
    let mut frames = [0; 1200];
    frames[..3].copy_from_slice(&[0x0a, 0x00, 0x00]); // empty STREAM in Initial
    let protected = 1200 - prefix.encoded_len(width, 1200).unwrap();
    let data_len = protected - width.bytes() - key.packet.tag_len();
    let mut illegal = [0; 1200];
    let len = seal_v1_long(
        &prefix,
        PacketNumber::new(count as u64).unwrap(),
        width,
        &frames[..data_len],
        &mut illegal,
        &RustlsPacketSealer(key),
    )
    .unwrap();
    for retry in [false, true] {
        let mut copy = illegal;
        let routed = routes
            .route_mut(path, now, &mut copy[..len], false)
            .unwrap();
        let OriginalInitialRoute::Pending(pending) = routed.context else {
            panic!("route must remain owned until expiry");
        };
        let session = pending.context_mut();
        let result = session.receive(routed.packet);
        if retry {
            assert!(matches!(result, Err(PendingInitialTlsError::Failed)));
        } else {
            assert!(matches!(result, Err(PendingInitialTlsError::Receive(_))));
        }
        assert!(session.tls().is_none());
    }
    assert!(matches!(
        storage_pool.try_acquire(),
        Err(PoolError::Exhausted)
    ));
    assert_eq!(
        routes.evict_expired_issued(now, &mut issued, |owner, hint| owner == hint),
        (0, 0)
    );
    assert!(
        issued.lookup(&issued_id).is_some(),
        "early timer did not scan hints"
    );
    assert_eq!(
        routes.prune_issued_initials(now, &mut issued, same_generation),
        1
    );
    assert!(
        issued.lookup(&issued_id).is_none(),
        "fatal TLS hint released before deadline"
    );
    // Simulate the timer handling a failure that had no separate maintenance pass.
    issued.register(issued_id, fresh_hint.clone()).unwrap();
    assert_eq!(
        routes.evict_expired_issued(expires, &mut issued, |owner, hint| owner == hint),
        (1, 1)
    );
    assert!(issued.lookup(&issued_id).is_none());
    issued.register(issued_id, fresh_hint).unwrap();
    assert_eq!(
        routes.prune_issued_initials(expires, &mut issued, |owner, hint| owner == hint),
        1
    );
    let recovered = storage_pool.try_acquire().unwrap();
    assert_eq!(recovered.as_ref().as_ptr(), storage_address);
    assert_eq!(recovered.as_ref()[4096..], [0; 512]);
}

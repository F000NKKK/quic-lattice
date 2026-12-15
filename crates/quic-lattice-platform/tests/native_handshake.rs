#![cfg(all(
    any(target_os = "linux", target_os = "macos", target_os = "windows"),
    any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc")
))]

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use async_lattice::native::Runtime;
use quic_lattice_model::{
    AckHistory, ConnectionSend, ConnectionSendError, Direction, EndpointRole, PacketNumber,
    PacketNumberWidth, StreamId, StreamOpening, VarInt,
};
use quic_lattice_platform::packet::{
    ReceivedLongPacket, RustlsCryptoReceive, RustlsPacketOpener, RustlsPacketSealer,
    receive_v1_long, seal_v1_long,
};
use quic_lattice_wire::{V1LongPrefix, V1PacketKind, decode_initial_credit, encode_crypto};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use tls_lattice::rustls::{
    ClientConfig, RootCertStore, RustlsClient, RustlsServer, ServerConfig, crypto, pki_types,
    quic::{Connection, KeyChange, Keys, Side, v1_initial_keys},
};
use transport_lattice::{
    NativeProvider,
    platform::{UdpBind, UdpSocket},
};

#[path = "native_handshake/acks.rs"]
mod acks;
use acks::acknowledge_short;
#[path = "native_handshake/probe.rs"]
mod probe;
#[path = "native_handshake/replay.rs"]
mod replay;

const ORIGINAL_DCID: &[u8] = b"initial0";
const CLIENT_CID: &[u8] = b"client00";
const SERVER_CID: &[u8] = b"server00";
const CLIENT_PARAMS: &[u8] = b"\x0f\x08client00";
// Connection ID parameters plus initial byte/stream opening credit.
const SERVER_PARAMS: &[u8] =
    b"\x00\x08initial0\x0f\x08server00\x04\x01\x08\x06\x01\x04\x08\x01\x02";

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

struct Peer<'a> {
    tls: Connection,
    source: &'static [u8],
    destination: &'static [u8],
    initial: Level<'a>,
    handshake: Level<'a>,
    application: Option<Keys>,
}

async fn flight(
    from: &mut Peer<'_>,
    to: &mut Peer<'_>,
    tx: &impl UdpSocket,
    rx: &impl UdpSocket,
) -> bool {
    let mut handshake = Vec::new();
    let changes = from.tls.write_hs(&mut handshake);
    assert!(
        !handshake.is_empty()
            || changes.is_some()
            || from.tls.is_handshaking()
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
        let receiving_keys = &receiving.keys.as_ref().unwrap().remote;
        let reordered = kind == V1PacketKind::Handshake;
        // The AWS-LC ClientHello can exceed one datagram with hybrid key exchange.
        // Initial starts at offset zero; Handshake fragments are sent out of order.
        let chunk = if reordered {
            (handshake.len() / 2).clamp(1, 950)
        } else {
            950
        };
        let pieces = handshake.len().div_ceil(chunk);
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
            let mut buffer = [0; 1400];
            let meta = rx.recv_from(&mut buffer).await.unwrap();
            assert_eq!(meta.peer, tx.local_addr().unwrap());
            assert!(!meta.truncated);
            let (ReceivedLongPacket::New(packet), tail) = receive_v1_long(
                &mut buffer[..meta.len],
                &mut receiving.history,
                &RustlsPacketOpener(receiving_keys),
            )
            .unwrap() else {
                panic!("unexpected duplicate")
            };
            assert!(tail.is_empty());
            let delivered = receiving.receive.feed(&packet, &mut to.tls).unwrap();
            if !reordered {
                assert_eq!(delivered, data.len());
            } else if start > 0 {
                assert_eq!(delivered, 0, "gap must block delivery");
            } else {
                assert_eq!(delivered, handshake.len());
            }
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

struct ShortRound {
    sent: quic_lattice_model::SentPackets,
    received: AckHistory<8>,
    epoch: Instant,
}

async fn send_short(
    from: &Peer<'_>,
    to: &Peer<'_>,
    tx: &impl UdpSocket,
    rx: &impl UdpSocket,
    message: &[u8; 4],
    send: &mut ConnectionSend,
    reverse: &mut ConnectionSend,
) -> ShortRound {
    use quic_lattice_model::{AckAdmission, ConnectionReceive, SentPacket, SentPackets};
    use quic_lattice_platform::packet::{
        OpenShortPacketError, ShortHeader, open_v1_short, seal_v1_short_in_place,
    };
    use quic_lattice_wire::{FlowCredit, FrameRef, StreamFrameEncoder};

    let (mut storage, mut other_storage) = ([0; 8], [0; 8]);
    let (mut occupancy, mut other_occupancy) = ([0; 1], [0; 1]);
    let sid = StreamId::new(0).unwrap();
    let other = StreamId::new(4).unwrap();
    let mut connection = ConnectionReceive::new(VarInt::new(8).unwrap(), 2);
    connection
        .register(sid, &mut storage, &mut occupancy, VarInt::new(4).unwrap())
        .unwrap();
    connection
        .register(
            other,
            &mut other_storage,
            &mut other_occupancy,
            VarInt::new(4).unwrap(),
        )
        .unwrap();
    let mut round = ShortRound {
        sent: SentPackets::new(3),
        received: AckHistory::new(),
        epoch: Instant::now(),
    };
    // Charge stream zero's whole final offset even though only its tail arrived.
    // The second stream must still make progress while zero is missing its start.
    let mut largest = None;
    for (i, (stream_id, stream_offset, end_stream, wanted_payload)) in [
        (sid, 2, true, &message[2..]),
        (other, 0, true, &message[..]),
        (sid, 0, false, &message[..2]),
    ]
    .into_iter()
    .enumerate()
    {
        let header = ShortHeader::new(to.source, PacketNumberWidth::Two, false, false).unwrap();
        let data_start = header.payload_offset();
        let mut packet = [0; 128];
        let frame = StreamFrameEncoder::new(
            stream_id,
            VarInt::new(stream_offset).unwrap(),
            end_stream,
            wanted_payload.len(),
        )
        .unwrap();
        let outgoing = send
            .reserve(
                stream_id,
                VarInt::new(stream_offset).unwrap(),
                wanted_payload.len(),
            )
            .unwrap();
        let credits = [
            FlowCredit::MaxData(connection.limit()),
            FlowCredit::MaxStreamData {
                id: sid,
                limit: VarInt::new(4).unwrap(),
            },
            FlowCredit::MaxStreamData {
                id: other,
                limit: VarInt::new(4).unwrap(),
            },
        ];
        let frame_len = frame.encoded_len()
            + credits
                .iter()
                .map(|credit| credit.encoded_len().unwrap())
                .sum::<usize>();
        let (payload, mut remainder) = frame.prepare(&mut packet[data_start..]).unwrap();
        payload.copy_from_slice(wanted_payload);
        for credit in credits {
            remainder = credit.encode(remainder).unwrap();
        }
        let number = PacketNumber::new(i as u64).unwrap();
        let len = seal_v1_short_in_place(
            &header,
            number,
            frame_len,
            &mut packet,
            &RustlsPacketSealer(&from.application.as_ref().unwrap().local),
        )
        .unwrap();
        let sent_at = round.epoch.elapsed();
        tx.send_to(&packet[..len], rx.local_addr().unwrap())
            .await
            .unwrap();
        round
            .sent
            .record_ack_eliciting_send(SentPacket { number, sent_at })
            .unwrap();
        assert_eq!(outgoing.commit(), [4, 4, 0][i]);
        let remote = RustlsPacketOpener(&to.application.as_ref().unwrap().remote);
        let mut phase_probe = packet;
        assert!(matches!(
            open_v1_short(
                &mut phase_probe[..len],
                to.source.len(),
                largest,
                true,
                &remote
            ),
            Err(OpenShortPacketError::KeyPhase),
        ));
        let mut buffer = [0; 128];
        let received = rx.recv_from(&mut buffer).await.unwrap();
        assert!(!received.truncated);
        let expected_payload_ptr = buffer[data_start..].as_ptr();
        let opened = open_v1_short(
            &mut buffer[..received.len],
            to.source.len(),
            largest,
            false,
            &remote,
        )
        .unwrap();
        assert_eq!(opened.destination_id(), to.source);
        assert_eq!(opened.number(), number);
        assert_eq!(opened.payload().len(), frame_len);
        assert_eq!(opened.payload().as_ptr(), expected_payload_ptr);
        let (
            FrameRef::Stream {
                offset,
                data,
                fin,
                id,
            },
            tail,
        ) = FrameRef::parse(opened.payload()).unwrap()
        else {
            panic!("expected application stream");
        };
        assert_eq!(id, stream_id);
        assert_eq!(fin, end_stream);
        assert_eq!(offset.get(), stream_offset);
        assert_eq!(data, wanted_payload);
        let mut tail = tail;
        for expected in credits {
            let (FrameRef::Credit(actual), rest) = FrameRef::parse(tail).unwrap() else {
                panic!("expected flow credit");
            };
            assert_eq!(actual, expected);
            match actual {
                FlowCredit::MaxData(limit) => reverse.increase_limit(limit),
                FlowCredit::MaxStreamData { id, limit } => {
                    reverse.increase_stream_limit(id, limit).unwrap()
                }
                _ => panic!("unexpected credit"),
            }
            tail = rest;
        }
        assert!(tail.is_empty());
        assert_eq!(
            connection.receive(id, offset, data, fin),
            Ok(if i == 1 { 4 } else { 2 })
        );
        assert_eq!(connection.used().get(), if i == 0 { 4 } else { 8 });
        if i < 2 {
            let stream = connection.stream(sid).unwrap();
            assert!(stream.front().is_empty());
            assert!(!stream.is_finished());
        }
        if i == 1 {
            assert_eq!(connection.stream(other).unwrap().front(), message);
            assert!(connection.consume(other, message.len()));
            assert!(connection.stream(other).unwrap().is_finished());
            assert_eq!(connection.used().get(), 8);
        }
        assert_eq!(round.received.record(opened.number()), AckAdmission::New);
        largest = Some(opened.number());
    }
    assert_eq!(connection.stream(sid).unwrap().front(), message);
    assert!(connection.consume(sid, message.len()));
    assert!(connection.stream(sid).unwrap().is_finished());
    round
}

#[test]
fn authenticates_tls_via_reordered_quic_crypto_over_native_udp() {
    native_handshake(false);
}

#[test]
fn restores_stream_after_dropping_an_encrypted_packet() {
    native_handshake(true);
}

fn native_handshake(replay_loss: bool) {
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
    server_config.alpn_protocols = vec![b"h3".to_vec()];
    server_config.send_tls13_tickets = 0;
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut client_config = ClientConfig::builder_with_provider(Arc::clone(&crypto))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"h3".to_vec()];
    let client = RustlsClient::new(Arc::new(client_config), "localhost".try_into().unwrap());
    let server = RustlsServer::new(Arc::new(server_config));
    let [[mut ci, mut ch], [mut si, mut sh]] = [[[0; 4096]; 2]; 2];
    let [[mut cim, mut chm], [mut sim, mut shm]] = [[[0; 512]; 2]; 2];
    let mut client = Peer {
        tls: client.start_quic_v1(CLIENT_PARAMS.to_vec()).unwrap(),
        source: CLIENT_CID,
        destination: ORIGINAL_DCID,
        initial: Level::new(
            RustlsCryptoReceive::initial(&mut ci, &mut cim).unwrap(),
            Some(v1_initial_keys(&crypto, ORIGINAL_DCID, Side::Client).unwrap()),
        ),
        handshake: Level::new(
            RustlsCryptoReceive::handshake(&mut ch, &mut chm).unwrap(),
            None,
        ),
        application: None,
    };
    let mut server = Peer {
        tls: server.start_quic_v1(SERVER_PARAMS.to_vec()).unwrap(),
        source: SERVER_CID,
        destination: CLIENT_CID,
        initial: Level::new(
            RustlsCryptoReceive::initial(&mut si, &mut sim).unwrap(),
            Some(v1_initial_keys(&crypto, ORIGINAL_DCID, Side::Server).unwrap()),
        ),
        handshake: Level::new(
            RustlsCryptoReceive::handshake(&mut sh, &mut shm).unwrap(),
            None,
        ),
        application: None,
    };
    let mut runtime = Runtime::new().unwrap();
    let reactor = runtime.handle().reactor().clone();
    let provider = NativeProvider::new(reactor.clone());
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(3), async {
            let local = "127.0.0.1:0".parse().unwrap();
            let client_socket = UdpBind::bind(&provider, local).await.unwrap();
            let server_socket = UdpBind::bind(&provider, local).await.unwrap();
            for _ in 0..12 {
                let client_progress =
                    flight(&mut client, &mut server, &client_socket, &server_socket).await;
                let server_progress =
                    flight(&mut server, &mut client, &server_socket, &client_socket).await;
                if client.application.is_some()
                    && server.application.is_some()
                    && !client.tls.is_handshaking()
                    && !server.tls.is_handshaking()
                {
                    // Only use extension values once TLS has authenticated both flights.
                    let server_credit =
                        decode_initial_credit(client.tls.quic_transport_parameters().unwrap())
                            .unwrap();
                    if replay_loss {
                        replay::restore_stream(
                            &client,
                            &server,
                            &client_socket,
                            &server_socket,
                            server_credit,
                        )
                        .await;
                        break;
                    }
                    let client_credit =
                        decode_initial_credit(server.tls.quic_transport_parameters().unwrap())
                            .unwrap();
                    let mut cs = ConnectionSend::new(server_credit.max_data, 2);
                    let mut ss = ConnectionSend::new(client_credit.max_data, 2);
                    let mut opens = StreamOpening::new(
                        EndpointRole::Client,
                        Direction::Bidirectional,
                        server_credit.opening_limit(Direction::Bidirectional),
                    )
                    .unwrap();
                    for expected in [0, 4] {
                        let id = opens.open_next().unwrap();
                        assert_eq!(id.get(), expected);
                        cs.register(
                            id,
                            server_credit.send_limit(id, EndpointRole::Server).unwrap(),
                        )
                        .unwrap();
                        ss.register(
                            id,
                            client_credit.send_limit(id, EndpointRole::Client).unwrap(),
                        )
                        .unwrap();
                    }
                    assert!(opens.open_next().is_err());
                    assert!(matches!(
                        ss.reserve(StreamId::new(0).unwrap(), VarInt::ZERO, 1),
                        Err(ConnectionSendError::StreamCredit)
                    ));
                    let client_round = send_short(
                        &client,
                        &server,
                        &client_socket,
                        &server_socket,
                        b"ping",
                        &mut cs,
                        &mut ss,
                    )
                    .await;
                    assert_eq!(ss.limit().get(), 8);
                    assert_eq!(ss.used(), VarInt::ZERO);
                    let server_round = send_short(
                        &server,
                        &client,
                        &server_socket,
                        &client_socket,
                        b"pong",
                        &mut ss,
                        &mut cs,
                    )
                    .await;
                    assert_eq!(ss.used().get(), 8);
                    acknowledge_short(
                        &client,
                        &server,
                        &client_socket,
                        &server_socket,
                        client_round,
                    )
                    .await;
                    acknowledge_short(
                        &server,
                        &client,
                        &server_socket,
                        &client_socket,
                        server_round,
                    )
                    .await;
                    probe::expect_pto_probe(
                        &client,
                        &server,
                        &client_socket,
                        &server_socket,
                        |deadline| reactor.sleep_until(deadline),
                    )
                    .await;
                    break;
                }
                assert!(client_progress || server_progress);
                if server.handshake.keys.is_some() {
                    client.destination = SERVER_CID;
                }
            }
        })
        .unwrap();
    assert!(!client.tls.is_handshaking() && !server.tls.is_handshaking());
    assert!(client.application.is_some() && server.application.is_some());
    assert_eq!(client.tls.alpn_protocol(), Some(&b"h3"[..]));
    assert_eq!(server.tls.alpn_protocol(), Some(&b"h3"[..]));
    assert_eq!(client.tls.quic_transport_parameters(), Some(SERVER_PARAMS));
    assert_eq!(server.tls.quic_transport_parameters(), Some(CLIENT_PARAMS));
    let label = b"quic-lattice native handshake test";
    assert_eq!(
        client
            .tls
            .export_keying_material([0; 32], label, None)
            .unwrap(),
        server
            .tls
            .export_keying_material([0; 32], label, None)
            .unwrap(),
    );
    assert!(client.handshake.history.ranges()[0].largest >= 1);
    assert!(server.handshake.history.ranges()[0].largest >= 1);
}

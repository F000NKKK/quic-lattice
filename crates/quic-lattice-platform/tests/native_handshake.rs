#![cfg(all(
    any(target_os = "linux", target_os = "macos", target_os = "windows"),
    any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc")
))]

use std::time::{Duration, Instant};

use async_lattice::native::Runtime;
use quic_lattice_model::{
    AckHistory, ConnectionSend, ConnectionSendError, Direction, EndpointRole, PacketNumber,
    PacketNumberWidth, StreamId, StreamOpening, VarInt,
};
use quic_lattice_platform::packet::{RustlsPacketOpener, RustlsPacketSealer};
use quic_lattice_wire::decode_initial_credit;
use transport_lattice::{
    NativeProvider,
    platform::{UdpBind, UdpSocket},
};

#[path = "native_handshake/coalesced.rs"]
mod coalesced;
#[path = "native_handshake/fixture.rs"]
mod fixture;
use fixture::{Peer, Scratch, flight, peers};
#[path = "native_handshake/acks.rs"]
mod acks;
use acks::acknowledge_short;
#[path = "native_handshake/idle.rs"]
mod idle;
#[path = "native_handshake/path.rs"]
mod path;
#[path = "native_handshake/probe.rs"]
mod probe;
#[path = "native_handshake/replay.rs"]
mod replay;
#[path = "native_handshake/stream_packet.rs"]
mod stream_packet;

const CLIENT_PARAMS: &[u8] = b"\x0f\x08client00\x01\x02\x40\x96";
// Connection ID parameters plus initial byte/stream opening credit.
const SERVER_PARAMS: &[u8] =
    b"\x00\x08initial0\x0f\x08server00\x04\x01\x08\x06\x01\x04\x08\x01\x02\x0a\x01\x05\x0b\x01\x11\x01\x02\x40\x64";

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
    native_handshake(Scenario::Recovery);
}

#[test]
fn restores_stream_after_dropping_an_encrypted_packet() {
    native_handshake(Scenario::Replay);
}

#[test]
fn admits_prepared_stream_data_and_fin_only_once_over_native_udp() {
    native_handshake(Scenario::StreamPacket);
}

#[test]
fn refreshed_idle_deadline_discards_later_authenticated_stream_over_native_udp() {
    native_handshake(Scenario::Idle);
}

#[test]
fn switches_test_udp_route_after_a_padded_authenticated_path_probe() {
    native_handshake(Scenario::Path);
}

#[test]
fn admits_coalesced_handshake_and_application_packets_over_native_udp() {
    native_handshake(Scenario::Coalesced);
}

#[derive(Clone, Copy)]
enum Scenario {
    Recovery,
    Replay,
    StreamPacket,
    Idle,
    Path,
    Coalesced,
}

fn native_handshake(scenario: Scenario) {
    let mut scratch = Scratch::new();
    let (mut client, mut server) = peers(&mut scratch, CLIENT_PARAMS, SERVER_PARAMS);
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
                    && !client.tls().is_handshaking()
                    && !server.tls().is_handshaking()
                {
                    // Only use extension values once TLS has authenticated both flights.
                    let server_credit =
                        decode_initial_credit(client.tls().quic_transport_parameters().unwrap())
                            .unwrap();
                    if matches!(scenario, Scenario::Replay) {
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
                    if matches!(scenario, Scenario::StreamPacket) {
                        stream_packet::exchange(
                            &client,
                            &server,
                            &client_socket,
                            &server_socket,
                            server_credit,
                        )
                        .await;
                        break;
                    }
                    if matches!(scenario, Scenario::Idle) {
                        idle::discard_after_expiry(
                            &client,
                            &server,
                            &client_socket,
                            &server_socket,
                        )
                        .await;
                        break;
                    }
                    if matches!(scenario, Scenario::Coalesced) {
                        coalesced::exchange(&client, &server, &client_socket, &server_socket).await;
                        break;
                    }
                    if matches!(scenario, Scenario::Path) {
                        let candidate = UdpBind::bind(&provider, local).await.unwrap();
                        path::exchange(
                            &client,
                            &server,
                            &client_socket,
                            &server_socket,
                            &candidate,
                        )
                        .await;
                        break;
                    }
                    let client_credit =
                        decode_initial_credit(server.tls().quic_transport_parameters().unwrap())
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
            }
        })
        .unwrap();
    assert!(!client.tls().is_handshaking() && !server.tls().is_handshaking());
    assert!(client.application.is_some() && server.application.is_some());
    assert_eq!(client.tls().alpn_protocol(), Some(&b"h3"[..]));
    assert_eq!(server.tls().alpn_protocol(), Some(&b"h3"[..]));
    assert_eq!(
        client.tls().quic_transport_parameters(),
        Some(SERVER_PARAMS)
    );
    assert_eq!(
        server.tls().quic_transport_parameters(),
        Some(CLIENT_PARAMS)
    );
    let label = b"quic-lattice native handshake test";
    assert_eq!(
        client
            .tls()
            .export_keying_material([0; 32], label, None)
            .unwrap(),
        server
            .tls()
            .export_keying_material([0; 32], label, None)
            .unwrap(),
    );
    assert!(client.reordered_handshake_seen());
    assert!(server.reordered_handshake_seen());
}

#[test]
fn path_allowance_tracks_native_udp_payload_at_socket_admission() {
    use quic_lattice_model::PathAmplification;

    let mut runtime = Runtime::new().unwrap();
    let provider = NativeProvider::new(runtime.handle().reactor().clone());
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(3), async {
            let local = "127.0.0.1:0".parse().unwrap();
            let client = UdpBind::bind(&provider, local).await.unwrap();
            let server = UdpBind::bind(&provider, local).await.unwrap();
            let client_addr = client.local_addr().unwrap();
            let server_addr = server.local_addr().unwrap();
            let mut path = PathAmplification::unvalidated();
            let payload = [0x55; 1200];
            let mut buffer = [0; 1200];

            assert!(path.reserve(1).is_none());
            client.send_to(&payload, server_addr).await.unwrap();
            let received = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(received.peer, client_addr);
            assert!(!received.truncated);
            path.receive_attributed(received.len as u64);
            assert_eq!(path.remaining(), Some(3600));

            // Abandon an unsent datagram, then send the same bytes from the
            // original receive buffer without spending the cancelled credit.
            {
                let _abandoned = path.reserve(1200).unwrap();
            }
            for _ in 0..3 {
                let sent = path.reserve(1200).unwrap();
                server
                    .send_to(&buffer[..received.len], client_addr)
                    .await
                    .unwrap();
                sent.commit();
                let mut echoed = [0; 1200];
                let reply = client.recv_from(&mut echoed).await.unwrap();
                assert_eq!(
                    (reply.peer, reply.len, reply.truncated),
                    (server_addr, 1200, false)
                );
                assert_eq!(echoed, payload);
            }
            assert!(path.reserve(1).is_none());
        })
        .unwrap();
}

#[test]
fn pending_route_reassembles_one_client_hello_across_udp_reads() {
    exercise_pending_route(fixture::PendingRouteCase::FrameRefusal);
}

#[test]
fn pending_route_advances_authenticated_handshake_on_issued_cid() {
    exercise_pending_route(fixture::PendingRouteCase::Complete);
}

#[test]
fn authenticated_pending_route_cannot_promote_at_deadline() {
    exercise_pending_route(fixture::PendingRouteCase::ExpiredPromotion);
}

#[test]
fn authenticated_handoff_converts_into_driver_route_and_reclaims_initial_storage() {
    exercise_pending_route(fixture::PendingRouteCase::DriverHandoff);
}

#[test]
fn pending_route_recovers_with_pto_without_receiving_an_initial_ack() {
    exercise_pending_route(fixture::PendingRouteCase::Probe);
}

#[test]
fn pending_route_fails_without_exposing_oversized_tls_output() {
    exercise_pending_route(fixture::PendingRouteCase::OutputBudget);
}

#[test]
fn pending_route_timer_reclaims_issued_hint_without_losing_a_parked_read() {
    exercise_pending_route(fixture::PendingRouteCase::OutputBudgetTimer);
}

#[test]
fn pending_route_driver_deadline_then_expiry_reuses_native_udp_read() {
    exercise_pending_route(fixture::PendingRouteCase::DriverTimer);
}

#[test]
fn pending_route_expiry_does_not_dispatch_a_later_driver_deadline() {
    exercise_pending_route(fixture::PendingRouteCase::DriverTimerAfterExpiry);
}

fn exercise_pending_route(case: fixture::PendingRouteCase) {
    let mut runtime = Runtime::new().unwrap();
    let sockets = NativeProvider::new(runtime.handle().reactor().clone());
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(3), async {
            let local = "127.0.0.1:0".parse().unwrap();
            let client = UdpBind::bind(&sockets, local).await.unwrap();
            let server = UdpBind::bind(&sockets, local).await.unwrap();
            fixture::pending_initial_roundtrip(
                &client,
                &server,
                CLIENT_PARAMS,
                SERVER_PARAMS,
                case,
            )
            .await;
        })
        .unwrap();
}

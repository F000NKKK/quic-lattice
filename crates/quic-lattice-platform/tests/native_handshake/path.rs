use std::time::{Duration, Instant};

use quic_lattice_model::{
    AckHistory, ConnectionReceive, PacketNumber, PacketNumberWidth, PathAmplification,
    PathChallenges, PathProof, PathSelection, PathSwitch, StreamId, VarInt,
};
use quic_lattice_platform::packet::{
    LongPacketSealing, ReceivedShortPacket, RustlsPacketOpener, RustlsPacketSealer, ShortHeader,
    StreamChunk, receive_v1_short, seal_v1_short_in_place,
};
use quic_lattice_wire::{FrameRef, PathProbe, StreamFrameEncoder};
use transport_lattice::platform::UdpSocket;

use super::Peer;

const DATAGRAM_SIZE: usize = 1200;

fn seal_probe(
    sender: &Peer<'_>,
    destination: &[u8],
    probe: PathProbe<'_>,
    number: u64,
    datagram: &mut [u8; DATAGRAM_SIZE],
) {
    let header = ShortHeader::new(destination, PacketNumberWidth::One, false, false).unwrap();
    let seal = RustlsPacketSealer(&sender.application.as_ref().unwrap().local);
    let payload_len = datagram.len() - header.payload_offset() - seal.tag_len();
    let payload = &mut datagram[header.payload_offset()..][..payload_len];
    probe.encode(payload).unwrap().fill(0);
    assert_eq!(
        seal_v1_short_in_place(
            &header,
            PacketNumber::new(number).unwrap(),
            payload_len,
            datagram,
            &seal
        )
        .unwrap(),
        DATAGRAM_SIZE
    );
}

async fn read_probe<'a>(
    receiver: &Peer<'_>,
    from: &impl UdpSocket,
    into: &impl UdpSocket,
    destination: &[u8],
    history: &mut AckHistory<4>,
    datagram: &'a mut [u8; DATAGRAM_SIZE],
) -> PathProbe<'a> {
    let received = into.recv_from(datagram).await.unwrap();
    assert_eq!(received.peer, from.local_addr().unwrap());
    assert_eq!(received.len, DATAGRAM_SIZE);
    assert!(!received.truncated);
    let head = ShortHeader::new(destination, PacketNumberWidth::One, false, false).unwrap();
    let data_ptr = datagram.as_ptr().wrapping_add(head.payload_offset() + 1);
    let open = RustlsPacketOpener(&receiver.application.as_ref().unwrap().remote);
    let ReceivedShortPacket::New(plain) =
        receive_v1_short(datagram, destination, history, false, &open).unwrap()
    else {
        panic!("expected authenticated probe packet");
    };
    let (FrameRef::PathProbe(probe), padding) = FrameRef::parse(plain.payload()).unwrap() else {
        panic!("expected path probe");
    };
    assert!(std::ptr::eq(probe.data().as_ptr(), data_ptr));
    assert_eq!(
        FrameRef::parse(padding),
        Ok((
            FrameRef::Padding {
                count: padding.len()
            },
            &[][..]
        ))
    );
    probe
}

pub(super) async fn exchange(
    client: &Peer<'_>,
    server: &Peer<'_>,
    tx: &impl UdpSocket,
    old_rx: &impl UdpSocket,
    rx: &impl UdpSocket,
) {
    let (mut output, mut input) = ([0; DATAGRAM_SIZE], [0; DATAGRAM_SIZE]);
    // Fixed only for a deterministic fixture, never a production token source.
    let token = b"probe123";
    let epoch = Instant::now();
    let route = (tx.local_addr().unwrap(), rx.local_addr().unwrap());
    let old_route = (route.0, old_rx.local_addr().unwrap());
    assert_ne!(route, old_route);
    // The test provisions spare connection IDs explicitly; it does not
    // implement NEW_CONNECTION_ID or the production socket routing table.
    let server_cid = b"server01";
    let client_cid = b"client01";
    assert_ne!(server.source, server_cid);
    assert_ne!(client.source, client_cid);
    let mut selection = PathSelection::new(old_route);
    assert!(selection.stage(route));
    assert_eq!(selection.active(), old_route);
    let id = StreamId::new(0).unwrap();
    let mut bytes = [0; 8];
    let mut bitmap = [0; 1];
    let max = VarInt::new(4).unwrap();
    let mut stream = ConnectionReceive::new(max, 1);
    stream.register(id, &mut bytes, &mut bitmap, max).unwrap();
    let mut server_history = AckHistory::<4>::new();
    exchange_stream(
        (client, server),
        (tx, old_rx),
        (&mut input, &mut output),
        (
            server.source,
            0,
            StreamChunk {
                id,
                offset: VarInt::ZERO,
                fin: false,
                data: b"ab",
            },
        ),
        &mut server_history,
        &mut stream,
    )
    .await;
    assert_eq!(stream.stream(id).unwrap().front(), b"ab");
    assert!(!stream.stream(id).unwrap().is_finished());

    let mut pending = PathChallenges::<_, 2>::new();
    let reserved = pending
        .reserve(
            route,
            *token,
            output.len(),
            epoch.elapsed(),
            Duration::from_secs(3),
        )
        .unwrap();
    seal_probe(
        client,
        server_cid,
        PathProbe::Challenge(token),
        1,
        &mut output,
    );
    tx.send_to(&output, route.1).await.unwrap();
    reserved.commit();
    let PathProbe::Challenge(request) =
        read_probe(server, tx, rx, server_cid, &mut server_history, &mut input).await
    else {
        panic!("expected challenge");
    };
    assert_eq!(request, token);
    let mut allowance = PathAmplification::unvalidated();
    allowance.receive_attributed(DATAGRAM_SIZE as u64);
    let reserved = allowance.reserve(DATAGRAM_SIZE as u64).unwrap();
    seal_probe(
        server,
        client_cid,
        PathProbe::Response(request),
        0,
        &mut output,
    );
    rx.send_to(&output, tx.local_addr().unwrap()).await.unwrap();
    reserved.commit();
    assert_eq!(allowance.remaining(), Some(2400));
    use async_lattice::io::OwnedBuffer;
    use quic_lattice_model::ConnectionTermination;
    use quic_lattice_platform::packet::{
        OwnedShortAdmission, ShortDispatch, receive_v1_short_owned,
    };
    let read = tx.recv_from(&mut input).await.unwrap();
    assert_eq!(
        (read.peer, read.truncated, read.len),
        (route.1, false, DATAGRAM_SIZE)
    );
    let header = ShortHeader::new(client_cid, PacketNumberWidth::One, false, false).unwrap();
    let payload_ptr = input.as_ptr().wrapping_add(header.payload_offset());
    let open = RustlsPacketOpener(&client.application.as_ref().unwrap().remote);
    let mut history = AckHistory::<4>::new();
    let OwnedShortAdmission::New(packet) = receive_v1_short_owned(
        OwnedBuffer::new(&mut input[..read.len]),
        client_cid,
        &mut history,
        false,
        &open,
    )
    .unwrap() else {
        panic!("expected authenticated response")
    };
    let mut state = ConnectionTermination::Open;
    let mut routed = None;
    let mut switched = None;
    assert_eq!(selection.active(), old_route);
    let ShortDispatch::Application(packet) = packet
        .dispatch_path_control(
            &mut state,
            epoch.elapsed(),
            Duration::from_millis(100),
            &mut pending,
            |proof| {
                assert!(routed.replace(proof).is_none());
                switched = selection.apply_proof(proof);
            },
        )
        .unwrap()
    else {
        panic!("expected the original open packet")
    };
    assert!(std::ptr::eq(packet.payload().as_ptr(), payload_ptr));
    assert_eq!(
        routed,
        Some(PathProof {
            path: route,
            minimum_mtu: true
        })
    );
    assert_eq!(
        pending.accept_authenticated_response(token, epoch.elapsed()),
        None
    );
    assert_eq!(
        switched,
        Some(PathSwitch {
            previous: old_route,
            active: route
        })
    );
    assert_eq!(selection.active(), route);

    // Keep the TLS keys, packet history and partially received stream.
    // The test driver uses the selected route to choose the UDP receiver.
    assert_eq!(selection.active().1, rx.local_addr().unwrap());
    exchange_stream(
        (client, server),
        (tx, rx),
        (&mut input, &mut output),
        (
            server_cid,
            2,
            StreamChunk {
                id,
                offset: VarInt::new(2).unwrap(),
                fin: true,
                data: b"cd",
            },
        ),
        &mut server_history,
        &mut stream,
    )
    .await;
    assert_eq!(stream.stream(id).unwrap().front(), b"abcd");
    assert!(stream.consume(id, 4));
    assert!(stream.stream(id).unwrap().is_finished());
}

async fn exchange_stream(
    (sender, receiver): (&Peer<'_>, &Peer<'_>),
    (tx, rx): (&impl UdpSocket, &impl UdpSocket),
    (input, output): (&mut [u8], &mut [u8]),
    (destination, number, chunk): (&[u8], u64, StreamChunk<'_>),
    history: &mut AckHistory<4>,
    stream: &mut ConnectionReceive<'_>,
) {
    let encoder =
        StreamFrameEncoder::new(chunk.id, chunk.offset, chunk.fin, chunk.data.len()).unwrap();
    let header = ShortHeader::new(destination, PacketNumberWidth::One, false, false).unwrap();
    let (body, _) = encoder
        .prepare(&mut output[header.payload_offset()..])
        .unwrap();
    body.copy_from_slice(chunk.data);
    let len = seal_v1_short_in_place(
        &header,
        PacketNumber::new(number).unwrap(),
        encoder.encoded_len(),
        output,
        &RustlsPacketSealer(&sender.application.as_ref().unwrap().local),
    )
    .unwrap();
    tx.send_to(&output[..len], rx.local_addr().unwrap())
        .await
        .unwrap();
    let read = rx.recv_from(input).await.unwrap();
    assert_eq!(
        (read.peer, read.truncated, read.len),
        (tx.local_addr().unwrap(), false, len)
    );
    let ReceivedShortPacket::New(packet) = receive_v1_short(
        &mut input[..read.len],
        destination,
        history,
        false,
        &RustlsPacketOpener(&receiver.application.as_ref().unwrap().remote),
    )
    .unwrap() else {
        panic!("expected application packet")
    };
    assert_eq!(packet.number().get(), number);
    let (
        FrameRef::Stream {
            id,
            offset,
            data,
            fin,
        },
        rest,
    ) = FrameRef::parse(packet.payload()).unwrap()
    else {
        panic!("expected stream frame")
    };
    assert!(rest.is_empty());
    assert_eq!(
        (id, offset, data, fin),
        (chunk.id, chunk.offset, chunk.data, chunk.fin)
    );
    assert_eq!(stream.receive(id, offset, data, fin).unwrap(), data.len());
}

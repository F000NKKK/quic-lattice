use std::{
    alloc::Layout,
    time::{Duration, Instant},
};

use mem_materia::native::{PoolError, SlabPool};

use quic_lattice_model::{
    AckHistory, ConnectionReceive, LocalConnectionIds, PacketNumber, PacketNumberWidth,
    PathAmplification, PathChallenges, PathProof, PathSelection, PathSwitch, PeerConnectionIds,
    StreamId, VarInt,
};
use quic_lattice_platform::packet::{
    LongPacketSealing, ReceivedShortPacket, RustlsPacketOpener, RustlsPacketSealer, ShortHeader,
    StreamChunk, receive_v1_short, seal_v1_short_in_place,
};
use quic_lattice_platform::routing::{
    RoutedShortAdmission, ShortReceiveContext, receive_routed_v1_short_owned,
};
use quic_lattice_wire::{
    ConnectionIdFrame, FrameRef, NewConnectionId, PathProbe, StreamFrameEncoder,
};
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
    let stream_pool =
        SlabPool::new(Layout::from_size_align(DATAGRAM_SIZE, 64).unwrap(), 1).unwrap();
    // Fixed only for a deterministic fixture, never a production token source.
    let token = b"probe123";
    let epoch = Instant::now();
    let route = (tx.local_addr().unwrap(), rx.local_addr().unwrap());
    let old_route = (route.0, old_rx.local_addr().unwrap());
    assert_ne!(route, old_route);
    let mut client_history = AckHistory::<4>::new();
    let mut server_history = AckHistory::<4>::new();
    let one = VarInt::new(1).unwrap();
    // Advertise spare IDs on the original authenticated route, and retain
    // only the checked ID and reset token in bounded connection state.
    let server_reset = [0x51; 16];
    let server_offer = NewConnectionId::new(one, VarInt::ZERO, b"server01", &server_reset).unwrap();
    let from_server = exchange_id(
        (server, client),
        (old_rx, tx),
        (&mut input, &mut output),
        (client.source, 0, ConnectionIdFrame::New(server_offer)),
        &mut client_history,
    )
    .await;
    assert_eq!(from_server, ConnectionIdFrame::New(server_offer));
    let ConnectionIdFrame::New(from_server) = from_server else {
        unreachable!()
    };
    let mut server_routes = LocalConnectionIds::<_, 8>::new(2).unwrap();
    let old_destination: [u8; 8] = server.source.try_into().unwrap();
    server_routes.register(old_destination, 1_u8).unwrap();
    server_routes
        .register(from_server.connection_id().try_into().unwrap(), 1)
        .unwrap();
    let mut server_ids = PeerConnectionIds::<_, 2>::new(old_route, server.source, None).unwrap();
    assert_eq!(
        server_ids.receive(
            from_server.sequence(),
            from_server.retire_prior_to(),
            from_server.connection_id(),
            from_server.reset_token(),
            &mut [],
        ),
        Ok(0)
    );
    let server_cid = server_ids.bind(route).unwrap().connection_id();

    let client_reset = [0x43; 16];
    let client_offer = NewConnectionId::new(one, VarInt::ZERO, b"client01", &client_reset).unwrap();
    let from_client = exchange_id(
        (client, server),
        (tx, old_rx),
        (&mut input, &mut output),
        (server.source, 0, ConnectionIdFrame::New(client_offer)),
        &mut server_history,
    )
    .await;
    assert_eq!(from_client, ConnectionIdFrame::New(client_offer));
    let ConnectionIdFrame::New(from_client) = from_client else {
        unreachable!()
    };
    let mut client_ids =
        PeerConnectionIds::<_, 2>::new((old_route.1, old_route.0), client.source, None).unwrap();
    assert_eq!(
        client_ids.receive(
            from_client.sequence(),
            from_client.retire_prior_to(),
            from_client.connection_id(),
            from_client.reset_token(),
            &mut [],
        ),
        Ok(0)
    );
    let client_cid = client_ids.bind((route.1, route.0)).unwrap().connection_id();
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
    exchange_stream(
        (client, server),
        (tx, old_rx),
        (&stream_pool, &mut output),
        (
            server.source,
            1,
            StreamChunk {
                id,
                offset: VarInt::ZERO,
                fin: false,
                data: b"ab",
            },
        ),
        &server_routes,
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
        2,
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
        1,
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
    let OwnedShortAdmission::New(packet) = receive_v1_short_owned(
        OwnedBuffer::new(&mut input[..read.len]),
        client_cid,
        &mut client_history,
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
        (&stream_pool, &mut output),
        (
            server_cid,
            3,
            StreamChunk {
                id,
                offset: VarInt::new(2).unwrap(),
                fin: true,
                data: b"cd",
            },
        ),
        &server_routes,
        &mut server_history,
        &mut stream,
    )
    .await;
    assert_eq!(stream.stream(id).unwrap().front(), b"abcd");
    assert!(stream.consume(id, 4));
    assert!(stream.stream(id).unwrap().is_finished());
    // The peer retires sequence zero via a new advertisement on the selected
    // path. The full table admits the replacement, not a third active ID.
    let replacement_token = [0x52; 16];
    let replacement = NewConnectionId::new(
        VarInt::new(2).unwrap(),
        one,
        b"server02",
        &replacement_token,
    )
    .unwrap();
    let updated = exchange_id(
        (server, client),
        (rx, tx),
        (&mut input, &mut output),
        (client_cid, 2, ConnectionIdFrame::New(replacement)),
        &mut client_history,
    )
    .await;
    let ConnectionIdFrame::New(updated) = updated else {
        panic!("expected replacement")
    };
    let mut retire_out = [VarInt::new(99).unwrap(); 1];
    let count = server_ids
        .receive(
            updated.sequence(),
            updated.retire_prior_to(),
            updated.connection_id(),
            updated.reset_token(),
            &mut retire_out,
        )
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(retire_out[0], VarInt::ZERO);
    let server_cid = server_ids.bind(route).unwrap();
    assert_eq!(server_cid.sequence(), one);
    let retired = ConnectionIdFrame::Retire(retire_out[0]);
    let received = exchange_id(
        (client, server),
        (tx, rx),
        (&mut input, &mut output),
        (server_cid.connection_id(), 4, retired),
        &mut server_history,
    )
    .await;
    assert_eq!(received, retired);
    assert!(server_routes.retire(&old_destination, &1));
    assert_eq!(server_routes.lookup(&old_destination), None);
    assert_eq!(server_routes.lookup(server_cid.connection_id()), Some(&1));
}

async fn exchange_stream(
    (sender, receiver): (&Peer<'_>, &Peer<'_>),
    (tx, rx): (&impl UdpSocket, &impl UdpSocket),
    (pool, output): (&SlabPool, &mut [u8]),
    (destination, number, chunk): (&[u8], u64, StreamChunk<'_>),
    routes: &LocalConnectionIds<u8, 8>,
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
    use async_lattice::io::OwnedBuffer;
    use quic_lattice_platform::packet::OwnedShortAdmission;

    let mut lease = pool.try_acquire().unwrap();
    let original = lease.as_ref().as_ptr();
    let read = rx.recv_from(lease.as_mut()).await.unwrap();
    assert_eq!(
        (read.peer, read.truncated, read.len),
        (tx.local_addr().unwrap(), false, len)
    );
    let mut datagram = OwnedBuffer::new(lease);
    datagram.retain(0..read.len).unwrap();
    let open = RustlsPacketOpener(&receiver.application.as_ref().unwrap().remote);
    let Some(RoutedShortAdmission {
        route,
        admission: OwnedShortAdmission::New(packet),
    }) = receive_routed_v1_short_owned(routes, datagram, read.truncated, |route| {
        assert_eq!(
            route, &1,
            "both issued destination IDs select the same state"
        );
        Some(ShortReceiveContext {
            history,
            expected_phase: false,
            protection: &open,
        })
    })
    .unwrap()
    else {
        panic!("expected application packet on the selected connection")
    };
    assert_eq!(route, &1);
    assert_eq!(
        packet.payload().as_ptr(),
        original.wrapping_add(header.payload_offset())
    );
    assert!(matches!(pool.try_acquire(), Err(PoolError::Exhausted)));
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
    drop(packet);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), original);
}

async fn exchange_id<'a>(
    (sender, receiver): (&Peer<'_>, &Peer<'_>),
    (tx, rx): (&impl UdpSocket, &impl UdpSocket),
    (input, output): (&'a mut [u8], &mut [u8]),
    (destination, number, frame): (&[u8], u64, ConnectionIdFrame<'_>),
    history: &mut AckHistory<4>,
) -> ConnectionIdFrame<'a> {
    let header = ShortHeader::new(destination, PacketNumberWidth::One, false, false).unwrap();
    // PADDING also ensures a sufficient header-protection sample for the
    // shortest RETIRE_CONNECTION_ID frame.
    frame
        .encode(&mut output[header.payload_offset()..][..frame.encoded_len() + 2])
        .unwrap()
        .fill(0);
    let len = seal_v1_short_in_place(
        &header,
        PacketNumber::new(number).unwrap(),
        frame.encoded_len() + 2,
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
    let base = input.as_ptr();
    let ReceivedShortPacket::New(packet) = receive_v1_short(
        &mut input[..read.len],
        destination,
        history,
        false,
        &RustlsPacketOpener(&receiver.application.as_ref().unwrap().remote),
    )
    .unwrap() else {
        panic!("expected authenticated connection-ID frame")
    };
    assert_eq!(packet.number().get(), number);
    let (FrameRef::ConnectionId(decoded), padding) = FrameRef::parse(packet.payload()).unwrap()
    else {
        panic!("expected connection-ID frame")
    };
    assert_eq!(padding, &[0; 2]);
    if let ConnectionIdFrame::New(id) = decoded {
        assert!(std::ptr::eq(
            id.connection_id().as_ptr(),
            base.wrapping_add(header.payload_offset() + 4)
        ));
    }
    decoded
}

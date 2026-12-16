use std::alloc::Layout;

use mem_materia::native::{PoolError, SlabPool};
use quic_lattice_model::{
    AckHistory, LocalConnectionIds, PacketNumber, PacketNumberWidth, StreamId, VarInt,
};
use quic_lattice_platform::{
    packet::{
        ReceivedLongPacket, ReceivedShortPacket, RustlsPacketOpener, RustlsPacketSealer,
        ShortHeader, seal_v1_long, seal_v1_short_in_place,
    },
    routing::{RoutedLongTailStep, route_existing_v1_long},
};
use quic_lattice_wire::{FrameRef, StreamFrameEncoder, V1LongPrefix, V1PacketKind};
use transport_lattice::platform::UdpSocket;

use super::fixture::{Peer, handshake_keys};

pub(super) async fn exchange(
    sender: &Peer<'_>,
    receiver: &Peer<'_>,
    tx: &impl UdpSocket,
    rx: &impl UdpSocket,
) {
    // The test fixture retains Handshake keys until transport confirmation.
    let sending_handshake = RustlsPacketSealer(&handshake_keys(sender).local);
    let sending_application = RustlsPacketSealer(&sender.application.as_ref().unwrap().local);
    let receiving_handshake = RustlsPacketOpener(&handshake_keys(receiver).remote);
    let receiving_application = RustlsPacketOpener(&receiver.application.as_ref().unwrap().remote);
    let mut datagram = [0; 320];
    let number = PacketNumber::new(37).unwrap();
    let width = PacketNumberWidth::Two;
    let prefix =
        V1LongPrefix::new(V1PacketKind::Handshake, receiver.source, sender.source, &[]).unwrap();
    let mut ping = [0; 12];
    ping[0] = 1;
    let handshake_len = seal_v1_long(
        &prefix,
        number,
        width,
        &ping,
        &mut datagram,
        &sending_handshake,
    )
    .unwrap();
    let header = ShortHeader::new(receiver.source, width, false, false).unwrap();
    let stream = StreamId::new(0).unwrap();
    let frame = StreamFrameEncoder::new(stream, VarInt::ZERO, true, 4).unwrap();
    let short = &mut datagram[handshake_len..];
    let (body, _) = frame
        .prepare(&mut short[header.payload_offset()..])
        .unwrap();
    body.copy_from_slice(b"data");
    let short_len = seal_v1_short_in_place(
        &header,
        number,
        frame.encoded_len(),
        short,
        &sending_application,
    )
    .unwrap();
    let total = handshake_len + short_len;

    tx.send_to(&datagram[..total], rx.local_addr().unwrap())
        .await
        .unwrap();
    let pool = SlabPool::new(Layout::from_size_align(320, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let base = lease.as_ref().as_ptr();
    let meta = rx.recv_from(lease.as_mut()).await.unwrap();
    assert_eq!(
        (meta.peer, meta.truncated, meta.len),
        (tx.local_addr().unwrap(), false, total)
    );
    let mut routes = LocalConnectionIds::<_, 8>::new(1).unwrap();
    routes
        .register(receiver.source.try_into().unwrap(), 1)
        .unwrap();
    let routed = route_existing_v1_long(&routes, &mut lease.as_mut()[..total], meta.truncated)
        .unwrap()
        .unwrap();
    assert_eq!(*routed.route, 1);
    let (first, mut tail) = routed.into_packets();
    assert_eq!(first.kind(), V1PacketKind::Handshake);
    let mut handshake = AckHistory::<4>::new();
    let mut application = AckHistory::<4>::new();
    let ReceivedLongPacket::New(packet) =
        first.receive(&mut handshake, &receiving_handshake).unwrap()
    else {
        panic!("expected new Handshake packet");
    };
    assert_eq!(packet.header().as_ptr(), base);
    assert_eq!(packet.payload(), ping);
    assert!(application.ranges().is_empty());
    assert!(matches!(
        tail.next_long().unwrap(),
        RoutedLongTailStep::NoLongPacket
    ));
    let Some(ReceivedShortPacket::New(packet)) = tail
        .receive_short(&mut application, false, &receiving_application)
        .unwrap()
    else {
        panic!("the same number in the Application space is not a duplicate");
    };
    assert_eq!(
        packet.payload().as_ptr(),
        base.wrapping_add(handshake_len + header.payload_offset())
    );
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
        panic!("expected STREAM frame");
    };
    assert_eq!(
        (id, offset, data, fin),
        (stream, VarInt::ZERO, b"data".as_slice(), true)
    );
    assert!(rest.is_empty());
    assert_eq!(handshake.ranges()[0].largest, number.get());
    assert_eq!(application.ranges()[0].largest, number.get());
    assert!(matches!(pool.try_acquire(), Err(PoolError::Exhausted)));
    drop(lease);
    assert_eq!(pool.try_acquire().unwrap().as_ref().as_ptr(), base);
}

use quic_lattice_model::{
    AckHistory, ConnectionReceive, ConnectionSend, InitialCredit, PacketNumberWidth, PacketNumbers,
    StreamId, VarInt,
};
use quic_lattice_platform::packet::{
    ReceiveShortPacketError, ReceivedShortPacket, RustlsPacketOpener, RustlsPacketSealer,
    ShortHeader, StreamChunk, receive_v1_short, seal_stream_v1_short,
};
use quic_lattice_wire::FrameRef;
use transport_lattice::platform::UdpSocket;

use super::Peer;

pub(super) async fn exchange(
    client: &Peer<'_>,
    server: &Peer<'_>,
    tx: &impl UdpSocket,
    rx: &impl UdpSocket,
    limits: InitialCredit,
) {
    let v = |n| VarInt::new(n).unwrap();
    let mut numbers = PacketNumbers::new();
    let mut credit = ConnectionSend::new(limits.max_data, 1);
    let id = StreamId::new(0).unwrap();
    credit.register(id, limits.bidi_remote).unwrap();
    let mut window = [0; 8];
    let mut occupancy = [0; 1];
    let mut receiver = ConnectionReceive::new(limits.max_data, 1);
    receiver
        .register(id, &mut window, &mut occupancy, limits.bidi_remote)
        .unwrap();
    let mut history = AckHistory::<4>::new();
    let header = ShortHeader::new(server.source, PacketNumberWidth::One, false, false).unwrap();
    let seal = RustlsPacketSealer(&client.application.as_ref().unwrap().local);
    let open = RustlsPacketOpener(&server.application.as_ref().unwrap().remote);
    let mut out = [0; 128];
    let mut datagram = [0; 128];
    let data = StreamChunk {
        id,
        offset: VarInt::ZERO,
        fin: false,
        data: b"dns",
    };

    // Abandon locally after sealing: credit stays available, the nonce does not.
    let draft =
        seal_stream_v1_short(&header, data, &mut numbers, &mut credit, &mut out, &seal).unwrap();
    assert_eq!(draft.number().get(), 0);
    {
        let _abandoned = draft;
    }
    assert_eq!(credit.used(), VarInt::ZERO);
    let packet =
        seal_stream_v1_short(&header, data, &mut numbers, &mut credit, &mut out, &seal).unwrap();
    assert_eq!(packet.number().get(), 1);
    let len = packet.as_bytes().len();
    tx.send_to(packet.as_bytes(), rx.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(packet.commit(), 3);

    let received = rx.recv_from(&mut datagram).await.unwrap();
    assert_eq!(received.peer, tx.local_addr().unwrap());
    assert_eq!(received.len, len);
    assert!(!received.truncated);
    let mut cid_probe = datagram;
    assert!(matches!(
        receive_v1_short(
            &mut cid_probe[..received.len],
            b"not-here",
            &mut history,
            false,
            &open
        ),
        Err(ReceiveShortPacketError::Destination)
    ));
    assert_eq!(cid_probe, datagram, "wrong CID never reaches protection");
    assert!(history.ranges().is_empty());
    let mut tag_failure = datagram;
    tag_failure[received.len - 1] ^= 1;
    assert!(matches!(
        receive_v1_short(
            &mut tag_failure[..received.len],
            server.source,
            &mut history,
            false,
            &open
        ),
        Err(ReceiveShortPacketError::Open(_))
    ));
    assert!(history.ranges().is_empty());
    let ReceivedShortPacket::New(plain) = receive_v1_short(
        &mut datagram[..received.len],
        server.source,
        &mut history,
        false,
        &open,
    )
    .unwrap() else {
        panic!("expected application packet")
    };
    let (
        FrameRef::Stream {
            id: active,
            offset,
            fin,
            data,
        },
        remaining,
    ) = FrameRef::parse(plain.payload()).unwrap()
    else {
        panic!("expected STREAM frame")
    };
    assert!(remaining.is_empty());
    assert_eq!((active, offset, fin), (id, VarInt::ZERO, false));
    assert_eq!(receiver.receive(active, offset, data, fin), Ok(3));

    // Model an ordinary network duplicate. It cannot reach the receive window.
    tx.send_to(&out[..len], rx.local_addr().unwrap())
        .await
        .unwrap();
    let duplicate = rx.recv_from(&mut datagram).await.unwrap();
    assert!(matches!(
        receive_v1_short(
            &mut datagram[..duplicate.len],
            server.source,
            &mut history,
            false,
            &open
        )
        .unwrap(),
        ReceivedShortPacket::Duplicate
    ));
    assert_eq!(receiver.used(), v(3));
    assert_eq!(history.ranges().len(), 1);

    // Empty FIN is an independent packet and does not debit cumulative credit.
    let fin = StreamChunk {
        id,
        offset: v(3),
        fin: true,
        data: b"",
    };
    let packet =
        seal_stream_v1_short(&header, fin, &mut numbers, &mut credit, &mut out, &seal).unwrap();
    assert_eq!(packet.number().get(), 2);
    tx.send_to(packet.as_bytes(), rx.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(packet.commit(), 0);
    let received = rx.recv_from(&mut datagram).await.unwrap();
    let ReceivedShortPacket::New(plain) = receive_v1_short(
        &mut datagram[..received.len],
        server.source,
        &mut history,
        false,
        &open,
    )
    .unwrap() else {
        panic!("expected FIN packet")
    };
    let (
        FrameRef::Stream {
            id: active,
            offset,
            fin,
            data,
        },
        remaining,
    ) = FrameRef::parse(plain.payload()).unwrap()
    else {
        panic!("expected FIN STREAM frame")
    };
    assert!(remaining.is_empty());
    assert_eq!(
        (active, offset, fin, data),
        (id, v(3), true, b"".as_slice())
    );
    assert_eq!(receiver.receive(active, offset, data, fin), Ok(0));
    assert_eq!(receiver.stream(id).unwrap().front(), b"dns");
    assert!(receiver.consume(id, 3));
    assert!(receiver.stream(id).unwrap().is_finished());
    assert_eq!(history.ranges()[0].smallest, 1);
    assert_eq!(history.ranges()[0].largest, 2);
    assert_eq!(credit.used(), v(3));
}

use std::time::{Duration, Instant};

use quic_lattice_model::{
    AckHistory, PacketNumber, PacketNumberWidth, PathAmplification, PathChallenges, PathProof,
};
use quic_lattice_platform::packet::{
    LongPacketSealing, ReceivedShortPacket, RustlsPacketOpener, RustlsPacketSealer, ShortHeader,
    receive_v1_short, seal_v1_short_in_place,
};
use quic_lattice_wire::{FrameRef, PathProbe};
use transport_lattice::platform::UdpSocket;

use super::Peer;

const DATAGRAM_SIZE: usize = 1200;

fn seal_probe(
    sender: &Peer<'_>,
    receiver: &Peer<'_>,
    probe: PathProbe<'_>,
    datagram: &mut [u8; DATAGRAM_SIZE],
) {
    let header = ShortHeader::new(receiver.source, PacketNumberWidth::One, false, false).unwrap();
    let seal = RustlsPacketSealer(&sender.application.as_ref().unwrap().local);
    let payload_len = datagram.len() - header.payload_offset() - seal.tag_len();
    let payload = &mut datagram[header.payload_offset()..][..payload_len];
    probe.encode(payload).unwrap().fill(0);
    // Each direction uses this fixture's first Application Data packet number.
    assert_eq!(
        seal_v1_short_in_place(
            &header,
            PacketNumber::new(0).unwrap(),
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
    datagram: &'a mut [u8; DATAGRAM_SIZE],
) -> PathProbe<'a> {
    let received = into.recv_from(datagram).await.unwrap();
    assert_eq!(received.peer, from.local_addr().unwrap());
    assert_eq!(received.len, DATAGRAM_SIZE);
    assert!(!received.truncated);
    let head = ShortHeader::new(receiver.source, PacketNumberWidth::One, false, false).unwrap();
    let data_ptr = datagram.as_ptr().wrapping_add(head.payload_offset() + 1);
    let open = RustlsPacketOpener(&receiver.application.as_ref().unwrap().remote);
    let mut history = AckHistory::<4>::new();
    let ReceivedShortPacket::New(plain) =
        receive_v1_short(datagram, receiver.source, &mut history, false, &open).unwrap()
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
    rx: &impl UdpSocket,
) {
    let (mut output, mut input) = ([0; DATAGRAM_SIZE], [0; DATAGRAM_SIZE]);
    // Fixed only for a deterministic fixture, never a production token source.
    let token = b"probe123";
    let epoch = Instant::now();
    let route = (tx.local_addr().unwrap(), rx.local_addr().unwrap());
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
    seal_probe(client, server, PathProbe::Challenge(token), &mut output);
    tx.send_to(&output, route.1).await.unwrap();
    reserved.commit();
    let PathProbe::Challenge(request) = read_probe(server, tx, rx, &mut input).await else {
        panic!("expected challenge");
    };
    assert_eq!(request, token);
    let mut allowance = PathAmplification::unvalidated();
    allowance.receive_attributed(DATAGRAM_SIZE as u64);
    let reserved = allowance.reserve(DATAGRAM_SIZE as u64).unwrap();
    seal_probe(server, client, PathProbe::Response(request), &mut output);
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
    let header = ShortHeader::new(client.source, PacketNumberWidth::One, false, false).unwrap();
    let payload_ptr = input.as_ptr().wrapping_add(header.payload_offset());
    let open = RustlsPacketOpener(&client.application.as_ref().unwrap().remote);
    let mut history = AckHistory::<4>::new();
    let OwnedShortAdmission::New(packet) = receive_v1_short_owned(
        OwnedBuffer::new(&mut input[..read.len]),
        client.source,
        &mut history,
        false,
        &open,
    )
    .unwrap() else {
        panic!("expected authenticated response")
    };
    let mut state = ConnectionTermination::Open;
    let mut routed = None;
    let ShortDispatch::Application(packet) = packet
        .dispatch_path_control(
            &mut state,
            epoch.elapsed(),
            Duration::from_millis(100),
            &mut pending,
            |proof| assert!(routed.replace(proof).is_none()),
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
}

use std::{alloc::Layout, time::Duration};

use async_lattice::io::OwnedBuffer;
use mem_materia::native::{PoolError, SlabPool};
use quic_lattice_model::{
    AckHistory, ConnectionIdle, ConnectionTermination, PacketNumber, PacketNumberWidth, StreamId,
    VarInt,
};
use quic_lattice_platform::packet::{
    OwnedShortAdmission, RustlsPacketOpener, RustlsPacketSealer, ShortDispatch, ShortHeader,
    receive_v1_short_owned, seal_v1_short_in_place,
};
use quic_lattice_wire::{FrameRef, StreamFrameEncoder, decode_max_idle_timeout};
use transport_lattice::platform::UdpSocket;

use super::Peer;

pub(super) async fn discard_after_expiry(
    client: &Peer<'_>,
    server: &Peer<'_>,
    tx: &impl UdpSocket,
    rx: &impl UdpSocket,
) {
    // Socket I/O and keys are real. Drive only the scheduling boundary with a
    // logical clock so the assertion does not depend on host load.
    let ms = Duration::from_millis;
    let mut idle = ConnectionIdle::new(Duration::ZERO);
    let mut state = ConnectionTermination::Open;
    let pto = ms(20);
    let local_offer = decode_max_idle_timeout(super::SERVER_PARAMS).unwrap();
    let peer_offer =
        decode_max_idle_timeout(server.tls().quic_transport_parameters().unwrap()).unwrap();
    assert_eq!(peer_offer, ms(150));
    assert_eq!(
        decode_max_idle_timeout(client.tls().quic_transport_parameters().unwrap()).unwrap(),
        local_offer,
    );
    let deadline = |value: &ConnectionIdle| value.deadline(local_offer, peer_offer, pto);
    let old = deadline(&idle).unwrap();
    let mut history = AckHistory::<8>::new();
    let server_address = rx.local_addr().unwrap();
    let client_address = tx.local_addr().unwrap();
    let header = ShortHeader::new(server.source, PacketNumberWidth::One, false, false).unwrap();
    let seal = RustlsPacketSealer(&client.application.as_ref().unwrap().local);
    let open = RustlsPacketOpener(&server.application.as_ref().unwrap().remote);
    let pool = SlabPool::new(Layout::from_size_align(128, 64).unwrap(), 1).unwrap();
    let mut wire = [0; 128];

    for (number, now, contents) in [
        (0, ms(75), b"one".as_slice()),
        (1, ms(175), b"late".as_slice()),
    ] {
        let id = StreamId::new(number * 4).unwrap();
        let encoder = StreamFrameEncoder::new(id, VarInt::ZERO, true, contents.len()).unwrap();
        let (payload, _) = encoder
            .prepare(&mut wire[header.payload_offset()..])
            .unwrap();
        payload.copy_from_slice(contents);
        let len = seal_v1_short_in_place(
            &header,
            PacketNumber::new(number).unwrap(),
            encoder.encoded_len(),
            &mut wire,
            &seal,
        )
        .unwrap();
        tx.send_to(&wire[..len], server_address).await.unwrap();

        let mut lease = pool.try_acquire().unwrap();
        let read = rx.recv_from(lease.as_mut()).await.unwrap();
        assert_eq!(read.peer, client_address);
        assert_eq!(read.len, len);
        assert!(!read.truncated);
        let mut owned = OwnedBuffer::new(lease);
        owned.retain(0..read.len).unwrap();
        let OwnedShortAdmission::New(packet) =
            receive_v1_short_owned(owned, server.source, &mut history, false, &open).unwrap()
        else {
            panic!("expected authenticated stream packet")
        };

        let expired = state.expire_idle(now, deadline(&idle));
        let admitted = packet.dispatch_termination(&mut state, now, pto).unwrap();
        if number == 0 {
            assert!(!expired);
            let ShortDispatch::Application(packet) = admitted else {
                panic!("expected live stream")
            };
            let (
                FrameRef::Stream {
                    data, fin: true, ..
                },
                tail,
            ) = FrameRef::parse(packet.payload()).unwrap()
            else {
                panic!("expected stream payload")
            };
            assert_eq!(data, contents);
            assert!(tail.is_empty());
            assert!(matches!(pool.try_acquire(), Err(PoolError::Exhausted)));
            drop(packet);
            idle.peer_packet_processed(now);
            assert!(!state.expire_idle(old, deadline(&idle)));
            assert_eq!(deadline(&idle), Some(ms(175)));
        } else {
            assert!(expired);
            assert!(matches!(admitted, ShortDispatch::Discard));
            assert_eq!(state, ConnectionTermination::Closed);
        }
        assert!(
            pool.try_acquire().is_ok(),
            "datagram lease must be released"
        );
    }
}

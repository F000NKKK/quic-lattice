use std::{
    alloc::Layout,
    time::{Duration, Instant},
};

use async_lattice::io::OwnedBuffer;
use mem_materia::native::{PoolError, SlabPool};

use quic_lattice_model::{
    AckDelayPolicy, AckEvent, AckHistory, ConnectionReceive, ConnectionSend, InitialCredit,
    PacketNumberWidth, PacketNumbers, PathRecovery, RttEstimator, SentPackets, StreamId, VarInt,
};
use quic_lattice_platform::packet::{
    OwnedShortAdmission, ReceiveShortPacketError, ReceivedShortPacket, RustlsPacketOpener,
    RustlsPacketSealer, ShortDispatch, ShortHeader, StreamChunk, receive_v1_short,
    receive_v1_short_owned, seal_tracked_ack_v1_short, seal_tracked_stream_v1_short,
};
use quic_lattice_wire::{AckFrameEncoder, FrameRef};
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
    let mut reset_window = [0; 8];
    let mut reset_occupancy = [0; 1];
    let mut receiver = ConnectionReceive::new(limits.max_data, 2);
    receiver
        .register(id, &mut window, &mut occupancy, limits.bidi_remote)
        .unwrap();
    let mut history = AckHistory::<8>::new();
    let mut sent = SentPackets::with_exact_history(2, 1);
    let epoch = Instant::now();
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
    let draft = seal_tracked_stream_v1_short(
        &header,
        data,
        (&mut numbers, &mut credit, &mut sent),
        epoch.elapsed(),
        &mut out,
        &seal,
    )
    .unwrap();
    assert_eq!(draft.number().get(), 0);
    {
        let _abandoned = draft;
    }
    assert_eq!(credit.used(), VarInt::ZERO);
    assert_eq!(sent.outstanding().len(), 0);
    let packet = seal_tracked_stream_v1_short(
        &header,
        data,
        (&mut numbers, &mut credit, &mut sent),
        epoch.elapsed(),
        &mut out,
        &seal,
    )
    .unwrap();
    assert_eq!(packet.number().get(), 1);
    let len = packet.as_bytes().len();
    tx.send_to(packet.as_bytes(), rx.local_addr().unwrap())
        .await
        .unwrap();
    assert_eq!(packet.commit(), 3);

    let headroom = 17;
    let pool = SlabPool::new(Layout::from_size_align(128, 64).unwrap(), 1).unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let original_address = lease.as_ref().as_ptr();
    let received = rx.recv_from(&mut lease.as_mut()[headroom..]).await.unwrap();
    assert_eq!(received.peer, tx.local_addr().unwrap());
    assert_eq!(received.len, len);
    assert!(!received.truncated);
    let mut cid_probe = out;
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
    assert_eq!(cid_probe, out, "wrong CID never reaches protection");
    assert!(history.ranges().is_empty());
    let mut tag_failure = out;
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
    let mut owned = OwnedBuffer::new(lease);
    owned.retain(headroom..headroom + received.len).unwrap();
    let OwnedShortAdmission::New(plain) =
        receive_v1_short_owned(owned, server.source, &mut history, false, &open).unwrap()
    else {
        panic!("expected application packet")
    };
    assert_eq!(plain.number().get(), 1);
    assert!(!plain.spin());
    assert_eq!(
        plain.payload().as_ptr(),
        original_address.wrapping_add(headroom + header.payload_offset())
    );
    let plain = plain.into_payload();
    assert!(matches!(pool.try_acquire(), Err(PoolError::Exhausted)));
    let (
        FrameRef::Stream {
            id: active,
            offset,
            fin,
            data,
        },
        remaining,
    ) = FrameRef::parse(plain.as_ref()).unwrap()
    else {
        panic!("expected STREAM frame")
    };
    assert!(remaining.is_empty());
    assert_eq!((active, offset, fin), (id, VarInt::ZERO, false));
    assert_eq!(receiver.receive(active, offset, data, fin), Ok(3));

    drop(plain);
    let mut lease = pool.try_acquire().unwrap();
    assert_eq!(lease.as_ref().as_ptr(), original_address);

    // An ordinary duplicate releases its lease without exposing frames.
    tx.send_to(&out[..len], rx.local_addr().unwrap())
        .await
        .unwrap();
    let duplicate = rx.recv_from(&mut lease.as_mut()[headroom..]).await.unwrap();
    assert!(!duplicate.truncated);
    let mut owned = OwnedBuffer::new(lease);
    owned.retain(headroom..headroom + duplicate.len).unwrap();
    assert!(matches!(
        receive_v1_short_owned(owned, server.source, &mut history, false, &open).unwrap(),
        OwnedShortAdmission::Duplicate
    ));
    assert!(pool.try_acquire().is_ok());
    let mut lease = pool.try_acquire().unwrap();
    tx.send_to(&out[..len], rx.local_addr().unwrap())
        .await
        .unwrap();
    let wrong = rx.recv_from(&mut lease.as_mut()[headroom..]).await.unwrap();
    assert!(!wrong.truncated);
    let mut owned = OwnedBuffer::new(lease);
    owned.retain(headroom..headroom + wrong.len).unwrap();
    assert!(matches!(
        receive_v1_short_owned(owned, b"not-here", &mut history, false, &open),
        Err(
            quic_lattice_platform::packet::OwnedShortError::Verification(
                ReceiveShortPacketError::Destination
            )
        )
    ));
    assert!(pool.try_acquire().is_ok());
    assert_eq!(receiver.used(), v(3));
    assert_eq!(history.ranges().len(), 1);

    // Empty FIN is an independent packet and does not debit cumulative credit.
    let fin = StreamChunk {
        id,
        offset: v(3),
        fin: true,
        data: b"",
    };
    let packet = seal_tracked_stream_v1_short(
        &header,
        fin,
        (&mut numbers, &mut credit, &mut sent),
        epoch.elapsed(),
        &mut out,
        &seal,
    )
    .unwrap();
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

    // The reverse direction sends a real encrypted ACK for both accepted
    // packets. The abandoned reservation never made it into either history.
    let mut ack_numbers = PacketNumbers::new();
    let mut ack_history = SentPackets::with_exact_history(0, 1);
    let server_seal = RustlsPacketSealer(&server.application.as_ref().unwrap().local);
    let client_open = RustlsPacketOpener(&client.application.as_ref().unwrap().remote);
    let ack_header = ShortHeader::new(client.source, PacketNumberWidth::One, false, false).unwrap();
    let frame = AckFrameEncoder::new(history.ranges(), VarInt::ZERO, None).unwrap();
    let packet = seal_tracked_ack_v1_short(
        &ack_header,
        &frame,
        (&mut ack_numbers, &mut ack_history),
        epoch.elapsed(),
        &mut out,
        &server_seal,
    )
    .unwrap();
    assert_eq!(packet.number().get(), 0);
    rx.send_to(packet.as_bytes(), tx.local_addr().unwrap())
        .await
        .unwrap();
    packet.commit();
    assert_eq!(ack_history.outstanding().len(), 0);
    assert_eq!(ack_history.last_ack_eliciting_send(), None);
    let received = tx.recv_from(&mut datagram).await.unwrap();
    assert_eq!(received.peer, rx.local_addr().unwrap());
    assert!(!received.truncated);
    let mut ack_reception = AckHistory::<4>::new();
    let ReceivedShortPacket::New(plain) = receive_v1_short(
        &mut datagram[..received.len],
        client.source,
        &mut ack_reception,
        false,
        &client_open,
    )
    .unwrap() else {
        panic!("expected reverse ACK packet")
    };
    let (FrameRef::Ack(ack), rest) = FrameRef::parse(plain.payload()).unwrap() else {
        panic!("expected reverse ACK frame");
    };
    assert!(rest.is_empty());
    let now = epoch.elapsed();
    let mut recovery = PathRecovery::new(RttEstimator::default(), Duration::from_millis(1));
    let event = AckEvent {
        now,
        received_at: now,
        ack_delay: Duration::ZERO,
        delay_policy: AckDelayPolicy::Ignore,
        peer_validated_local_address: true,
    };
    let mut expected = [1, 2].into_iter();
    let first = recovery
        .receive_ack(
            &mut sent,
            ack.ranges(),
            event,
            |packet| assert_eq!(Some(packet.number.get()), expected.next()),
            |_, _| panic!("both packets are acknowledged"),
        )
        .unwrap();
    assert_eq!(expected.next(), None);
    assert!(first.sample.is_some());
    let repeated = recovery
        .receive_ack(
            &mut sent,
            ack.ranges(),
            event,
            |_| panic!("retired sends must not be reported again"),
            |_, _| panic!("no packets remain in flight"),
        )
        .unwrap();
    assert!(repeated.sample.is_none());
    assert_eq!(sent.outstanding().len(), 0);
    assert_eq!(sent.last_ack_eliciting_send(), None);
    assert_eq!(credit.used(), v(3));

    // Exercise the new reset wire frame through protected native UDP and
    // charge its final size without inventing delivered stream bytes.
    use quic_lattice_model::{ApplicationErrorCode, PacketNumber};
    use quic_lattice_platform::packet::seal_v1_short_in_place;
    use quic_lattice_wire::StreamControl;
    let cancelled = StreamId::new(4).unwrap();
    receiver
        .register(cancelled, &mut reset_window, &mut reset_occupancy, v(4))
        .unwrap();
    let code = ApplicationErrorCode::new(3).unwrap();
    let control = StreamControl::Reset {
        id: cancelled,
        code,
        final_size: v(2),
    };
    control.encode(&mut out[header.payload_offset()..]).unwrap();
    let size = seal_v1_short_in_place(
        &header,
        PacketNumber::new(3).unwrap(),
        control.encoded_len(),
        &mut out,
        &seal,
    )
    .unwrap();
    tx.send_to(&out[..size], rx.local_addr().unwrap())
        .await
        .unwrap();
    let incoming = rx.recv_from(&mut datagram).await.unwrap();
    assert_eq!(incoming.peer, tx.local_addr().unwrap());
    assert!(!incoming.truncated);
    let ReceivedShortPacket::New(plain) = receive_v1_short(
        &mut datagram[..incoming.len],
        server.source,
        &mut history,
        false,
        &open,
    )
    .unwrap() else {
        panic!("expected reset packet");
    };
    let (
        FrameRef::StreamControl(StreamControl::Reset {
            id: reset_id,
            code: reset_code,
            final_size,
        }),
        tail,
    ) = FrameRef::parse(plain.payload()).unwrap()
    else {
        panic!("expected reset frame");
    };
    assert!(tail.is_empty());
    assert_eq!(reset_id, cancelled);
    receiver.reset(reset_id, final_size, reset_code).unwrap();
    let cancelled = receiver.stream(cancelled).unwrap();
    assert_eq!(cancelled.reset_code(), Some(code));
    assert!(!cancelled.is_finished());
    assert!(cancelled.front().is_empty());
    assert_eq!(receiver.used(), v(5));

    // Close the connection independently of the already cancelled stream.
    // The test drives a protected write and read, not a production endpoint.
    use quic_lattice_model::ConnectionTermination;
    use quic_lattice_wire::CloseKind;
    let close = CloseKind::Application(ApplicationErrorCode::new(0).unwrap());
    let reason = b"done";
    let len = 1 + close.encoded_len(reason.len()).unwrap();
    out[ack_header.payload_offset()] = 1; // PING ahead of the close must not be delivered.
    let (reason_bytes, _) = close
        .prepare(reason.len(), &mut out[ack_header.payload_offset() + 1..])
        .unwrap();
    reason_bytes.copy_from_slice(reason);
    let sealed = seal_v1_short_in_place(
        &ack_header,
        PacketNumber::new(1).unwrap(),
        len,
        &mut out,
        &server_seal,
    )
    .unwrap();
    let mut server_close = ConnectionTermination::default();
    let pto = Duration::from_millis(100);
    rx.send_to(&out[..sealed], tx.local_addr().unwrap())
        .await
        .unwrap();
    server_close.local_close_sent(epoch.elapsed(), pto);
    assert!(matches!(
        server_close,
        ConnectionTermination::Closing { .. }
    ));

    let mut lease = pool.try_acquire().unwrap();
    let address = lease.as_ref().as_ptr();
    let incoming = tx.recv_from(&mut lease.as_mut()[headroom..]).await.unwrap();
    assert_eq!(incoming.peer, rx.local_addr().unwrap());
    assert!(!incoming.truncated);
    let mut owned = OwnedBuffer::new(lease);
    owned.retain(headroom..headroom + incoming.len).unwrap();
    let OwnedShortAdmission::New(plain) = receive_v1_short_owned(
        owned,
        client.source,
        &mut ack_reception,
        false,
        &client_open,
    )
    .unwrap() else {
        panic!("expected close packet");
    };
    let mut client_close = ConnectionTermination::default();
    let now = epoch.elapsed();
    let ShortDispatch::PeerClosed(decoded) = plain
        .dispatch_termination(&mut client_close, now, pto)
        .unwrap()
    else {
        panic!("expected close to suppress application processing");
    };
    assert_eq!(decoded.frame().kind, close);
    assert_eq!(decoded.frame().reason, reason);
    assert_eq!(
        decoded.frame().reason.as_ptr(),
        address.wrapping_add(headroom + ack_header.payload_offset() + len - reason.len())
    );
    assert!(matches!(pool.try_acquire(), Err(PoolError::Exhausted)));
    drop(decoded);
    assert_eq!(
        client_close,
        ConnectionTermination::Draining {
            until: now + pto * 3
        }
    );
    assert!(!client_close.allows_application());

    // A later authenticated packet from the same peer cannot reopen delivery.
    out[ack_header.payload_offset()..ack_header.payload_offset() + 4]
        .copy_from_slice(&[1, 0, 0, 0]);
    let sealed = seal_v1_short_in_place(
        &ack_header,
        PacketNumber::new(2).unwrap(),
        4,
        &mut out,
        &server_seal,
    )
    .unwrap();
    rx.send_to(&out[..sealed], tx.local_addr().unwrap())
        .await
        .unwrap();
    let mut lease = pool.try_acquire().unwrap();
    let late = tx.recv_from(lease.as_mut()).await.unwrap();
    assert!(!late.truncated);
    let mut owned = OwnedBuffer::new(lease);
    owned.retain(0..late.len).unwrap();
    let OwnedShortAdmission::New(plain) = receive_v1_short_owned(
        owned,
        client.source,
        &mut ack_reception,
        false,
        &client_open,
    )
    .unwrap() else {
        panic!("expected a new authenticated packet");
    };
    assert!(matches!(
        plain
            .dispatch_termination(&mut client_close, now, pto)
            .unwrap(),
        ShortDispatch::Discard
    ));
    assert!(pool.try_acquire().is_ok());
    client_close.advance(now + pto * 3);
    assert_eq!(client_close, ConnectionTermination::Closed);
}

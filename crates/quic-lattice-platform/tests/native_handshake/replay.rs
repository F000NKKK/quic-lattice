use super::{
    AckHistory, ConnectionSend, Duration, EndpointRole, Instant, PacketNumber, PacketNumberWidth,
    Peer, StreamId, UdpSocket, VarInt, acks::exchange_ack, probe::exchange_ping,
};
use quic_lattice_model::{
    AckAdmission, AckDelayPolicy, AckEvent, ConnectionReceive, InitialCredit, LossAssessment,
    PathRecovery, RttEstimator, SentPacket, SentPackets,
};
use quic_lattice_platform::packet::{
    RustlsPacketOpener, RustlsPacketSealer, ShortHeader, open_v1_short, seal_v1_short_in_place,
};
use quic_lattice_wire::{FrameRef, StreamFrameEncoder};

pub(super) async fn restore_stream(
    client: &Peer<'_>,
    server: &Peer<'_>,
    tx: &impl UdpSocket,
    rx: &impl UdpSocket,
    credit: InitialCredit,
) {
    let sockets = (tx, rx);
    let peers = (client, server);
    let id = StreamId::new(0).unwrap();
    let limit = credit.send_limit(id, EndpointRole::Server).unwrap();
    let mut send = ConnectionSend::new(credit.max_data, 1);
    send.register(id, limit).unwrap();
    let mut bytes = [0; 8];
    let mut occupancy = [0; 1];
    let mut receive = ConnectionReceive::new(credit.max_data, 1);
    receive
        .register(id, &mut bytes, &mut occupancy, limit)
        .unwrap();

    let epoch = Instant::now();
    let mut sent = SentPackets::new(4);
    let mut history = AckHistory::new();
    let [original, tail_number, ping1, ping2, replay] =
        [0, 1, 2, 3, 4].map(|value| PacketNumber::new(value).unwrap());
    let head = Fragment {
        offset: VarInt::ZERO,
        data: b"qu",
        fin: false,
    };
    let tail = Fragment {
        offset: VarInt::new(2).unwrap(),
        data: b"ic",
        fin: true,
    };

    for (number, fragment, deliver) in [(original, head, false), (tail_number, tail, true)] {
        let reservation = send
            .reserve(id, fragment.offset, fragment.data.len())
            .unwrap();
        let receiver = deliver.then_some((&mut receive, None));
        let sent_at = fragment
            .send(peers, sockets, id, number, epoch, receiver)
            .await;
        sent.record_ack_eliciting_send(SentPacket { number, sent_at })
            .unwrap();
        assert_eq!(reservation.commit(), 2);
    }
    assert_eq!(history.record(tail_number), AckAdmission::New);
    assert_eq!(receive.used().get(), 4);
    assert!(receive.stream(id).unwrap().front().is_empty());
    assert!(!receive.stream(id).unwrap().is_finished());

    for (number, previous) in [(ping1, tail_number), (ping2, ping1)] {
        let sent_at = exchange_ping(client, server, sockets, number, previous, epoch).await;
        sent.record_ack_eliciting_send(SentPacket { number, sent_at })
            .unwrap();
        assert_eq!(history.record(number), AckAdmission::New);
    }

    let mut recovery = PathRecovery::new(RttEstimator::default(), Duration::from_millis(1));
    let mut input = [0; 128];
    let ack = exchange_ack(
        client,
        server,
        sockets,
        &history,
        (original, VarInt::ZERO),
        None,
        &mut input,
    )
    .await;
    let mut acked = [tail_number, ping1, ping2].into_iter();
    let mut pending = None;
    recovery
        .receive_ack(
            &mut sent,
            ack.ranges(),
            ack_event(epoch),
            |packet| assert_eq!(Some(packet.number), acked.next()),
            |packet, cause| {
                assert_eq!(packet.number, original);
                assert_eq!(cause, LossAssessment::PacketThreshold);
                assert!(pending.replace(head).is_none());
            },
        )
        .unwrap();
    assert_eq!(acked.next(), None);
    assert_eq!(sent.outstanding().len(), 0);

    // Re-seal the original bytes at the original stream offset in a new
    // packet, not by resending old ciphertext/packet number. No new credit.
    let fragment = pending.expect("loss schedules exactly the missing STREAM bytes");
    let reservation = send
        .reserve(id, fragment.offset, fragment.data.len())
        .unwrap();
    let sent_at = fragment
        .send(
            peers,
            sockets,
            id,
            replay,
            epoch,
            Some((&mut receive, Some(ping2))),
        )
        .await;
    sent.record_ack_eliciting_send(SentPacket {
        number: replay,
        sent_at,
    })
    .unwrap();
    assert_eq!(reservation.commit(), 0);
    assert_eq!(send.used().get(), 4);
    assert_eq!(receive.used().get(), 4);
    assert_eq!(receive.stream(id).unwrap().front(), b"quic");
    assert!(receive.consume(id, 4));
    assert!(receive.stream(id).unwrap().is_finished());

    assert_eq!(history.record(replay), AckAdmission::New);
    let ack = exchange_ack(
        client,
        server,
        sockets,
        &history,
        (tail_number, VarInt::ZERO),
        Some(original),
        &mut input,
    )
    .await;
    let mut acknowledged_replay = false;
    recovery
        .receive_ack(
            &mut sent,
            ack.ranges(),
            ack_event(epoch),
            |packet| {
                assert_eq!(packet.number, replay);
                assert!(!std::mem::replace(&mut acknowledged_replay, true));
            },
            |_, _| panic!("the retransmission was acknowledged"),
        )
        .unwrap();
    assert!(acknowledged_replay);
    assert_eq!(sent.outstanding().len(), 0);
}

fn ack_event(epoch: Instant) -> AckEvent {
    let received_at = epoch.elapsed();
    AckEvent {
        now: received_at,
        received_at,
        ack_delay: Duration::ZERO,
        delay_policy: AckDelayPolicy::Ignore,
        peer_validated_local_address: true,
    }
}

#[derive(Clone, Copy)]
struct Fragment {
    offset: VarInt,
    data: &'static [u8],
    fin: bool,
}

impl Fragment {
    async fn send(
        self,
        (client, server): (&Peer<'_>, &Peer<'_>),
        (tx, rx): (&impl UdpSocket, &impl UdpSocket),
        id: StreamId,
        number: PacketNumber,
        epoch: Instant,
        deliver: Option<(&mut ConnectionReceive<'_>, Option<PacketNumber>)>,
    ) -> Duration {
        let header = ShortHeader::new(server.source, PacketNumberWidth::Two, false, false).unwrap();
        let frame = StreamFrameEncoder::new(id, self.offset, self.fin, self.data.len()).unwrap();
        let mut datagram = [0; 128];
        let (body, _) = frame
            .prepare(&mut datagram[header.payload_offset()..])
            .unwrap();
        body.copy_from_slice(self.data);
        let size = seal_v1_short_in_place(
            &header,
            number,
            frame.encoded_len(),
            &mut datagram,
            &RustlsPacketSealer(&client.application.as_ref().unwrap().local),
        )
        .unwrap();
        let sent_at = epoch.elapsed();
        tx.send_to(&datagram[..size], rx.local_addr().unwrap())
            .await
            .unwrap();
        let packet = rx.recv_from(&mut datagram).await.unwrap();
        assert!(!packet.truncated);
        // Intentional test-only drop before the receiver admits this datagram.
        if let Some((receive, largest)) = deliver {
            let opened = open_v1_short(
                &mut datagram[..packet.len],
                server.source.len(),
                largest,
                false,
                &RustlsPacketOpener(&server.application.as_ref().unwrap().remote),
            )
            .unwrap();
            assert_eq!(opened.destination_id(), server.source);
            assert_eq!(opened.number(), number);
            let (
                FrameRef::Stream {
                    offset,
                    data,
                    fin,
                    id: stream,
                },
                rest,
            ) = FrameRef::parse(opened.payload()).unwrap()
            else {
                panic!("expected authenticated STREAM");
            };
            assert!(rest.is_empty());
            assert_eq!(
                (stream, offset, data, fin),
                (id, self.offset, self.data, self.fin)
            );
            assert_eq!(
                receive.receive(stream, offset, data, fin).unwrap(),
                self.data.len()
            );
        }
        sent_at
    }
}

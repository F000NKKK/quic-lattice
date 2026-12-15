use super::{Duration, PacketNumber, PacketNumberWidth, Peer, ShortRound, UdpSocket, VarInt};
use quic_lattice_platform::packet::{RustlsPacketOpener, RustlsPacketSealer};

pub(super) async fn acknowledge_short(
    sender: &Peer<'_>,
    receiver: &Peer<'_>,
    sender_socket: &impl UdpSocket,
    receiver_socket: &impl UdpSocket,
    mut round: ShortRound,
) {
    use quic_lattice_model::{
        AckDelayPolicy, AckEvent, PacketNumberSpace, PathRecovery, ProbePhase, RecoveryAction,
        RecoveryTimers, RttEstimator, SpaceTimers,
    };

    // Both endpoints used the first three short packet numbers for the
    // stream exchange. The reverse ACK uses the next unused number.
    let ack_number = PacketNumber::new(3).unwrap();
    let mut recovery = PathRecovery::new(RttEstimator::default(), Duration::from_millis(1));
    let before = RecoveryTimers {
        application_data: SpaceTimers::from_journal(&round.sent, None),
        ..RecoveryTimers::default()
    };
    // This test gives the model the post-handshake timer policy; it does not
    // implement QUIC's handshake-confirmation state machine.
    let phase = ProbePhase::Confirmed {
        max_ack_delay: Duration::ZERO,
    };
    let armed = recovery
        .next_deadline(before, round.epoch.elapsed(), phase)
        .unwrap();
    assert_eq!(
        (armed.space, armed.action),
        (PacketNumberSpace::ApplicationData, RecoveryAction::Probe)
    );

    let mut input = [0; 128];
    let frame = exchange_ack(
        sender,
        receiver,
        (sender_socket, receiver_socket),
        &round.received,
        ack_number,
        Some(PacketNumber::new(2).unwrap()),
        &mut input,
    )
    .await;
    let received_at = round.epoch.elapsed();
    let mut expected = [0, 1, 2].into_iter();
    let result = recovery
        .receive_ack(
            &mut round.sent,
            frame.ranges(),
            AckEvent {
                now: round.epoch.elapsed(),
                received_at,
                ack_delay: Duration::ZERO,
                delay_policy: AckDelayPolicy::Ignore,
                peer_validated_local_address: true,
            },
            |sent| assert_eq!(Some(sent.number.get()), expected.next()),
            |_, _| panic!("the authenticated ACK covers all three sends"),
        )
        .unwrap();
    assert_eq!(expected.next(), None);
    assert_eq!(
        recovery.rtt().latest(),
        result.sample.map(|sample| sample.elapsed())
    );
    assert!(result.sample.is_some());
    assert_eq!(round.sent.outstanding().len(), 0);
    assert_eq!(
        recovery.next_deadline(
            RecoveryTimers {
                application_data: result.timers,
                ..RecoveryTimers::default()
            },
            round.epoch.elapsed(),
            phase,
        ),
        None
    );
}

pub(super) async fn exchange_ack<'a>(
    sender: &Peer<'_>,
    receiver: &Peer<'_>,
    (sender_socket, receiver_socket): (&impl UdpSocket, &impl UdpSocket),
    history: &super::AckHistory<8>,
    ack_number: PacketNumber,
    largest_received: Option<PacketNumber>,
    input: &'a mut [u8; 128],
) -> quic_lattice_wire::AckFrameRef<'a> {
    use quic_lattice_platform::packet::{ShortHeader, open_v1_short, seal_v1_short_in_place};
    use quic_lattice_wire::{FrameRef, encode_ack};
    let header = ShortHeader::new(sender.source, PacketNumberWidth::Two, false, false).unwrap();
    let mut datagram = [0; 128];
    let payload = &mut datagram[header.payload_offset()..];
    let capacity = payload.len();
    let frame_len = capacity
        - encode_ack(history.ranges(), VarInt::ZERO, None, payload)
            .unwrap()
            .len();
    let size = seal_v1_short_in_place(
        &header,
        ack_number,
        frame_len,
        &mut datagram,
        &RustlsPacketSealer(&receiver.application.as_ref().unwrap().local),
    )
    .unwrap();
    receiver_socket
        .send_to(&datagram[..size], sender_socket.local_addr().unwrap())
        .await
        .unwrap();
    let packet = sender_socket.recv_from(input).await.unwrap();
    assert!(!packet.truncated);
    let opened = open_v1_short(
        &mut input[..packet.len],
        sender.source.len(),
        largest_received,
        false,
        &RustlsPacketOpener(&sender.application.as_ref().unwrap().remote),
    )
    .unwrap();
    assert_eq!(opened.destination_id(), sender.source);
    assert_eq!(opened.number(), ack_number);
    let (FrameRef::Ack(frame), rest) = FrameRef::parse(opened.payload()).unwrap() else {
        panic!("expected authenticated ACK");
    };
    assert!(rest.is_empty());
    assert_eq!(frame.delay(), VarInt::ZERO);
    frame
}

use std::future::Future;

use super::{AckHistory, Duration, Instant, PacketNumber, PacketNumberWidth, Peer, UdpSocket};
use quic_lattice_model::{
    AckAdmission, AckDelayPolicy, AckEvent, PacketNumberSpace, PathRecovery, ProbePhase,
    RecoveryAction, RecoveryTimers, RttEstimator, SentPacket, SentPackets, SpaceTimers, VarInt,
};
use quic_lattice_platform::packet::{
    RustlsPacketOpener, RustlsPacketSealer, ShortHeader, open_v1_short, seal_v1_short_in_place,
};
use quic_lattice_wire::FrameRef;

use super::acks::exchange_ack;

pub(super) async fn expect_pto_probe<F: Future<Output = ()>>(
    sender: &Peer<'_>,
    receiver: &Peer<'_>,
    tx: &impl UdpSocket,
    rx: &impl UdpSocket,
    sleep_until: impl FnOnce(Instant) -> F,
) {
    // Packets 0–3 in each direction were used by the STREAM/ACK exchange.
    let previous = PacketNumber::new(3).unwrap();
    let first = PacketNumber::new(4).unwrap();
    let probe = PacketNumber::new(5).unwrap();
    let epoch = Instant::now();
    let mut history = AckHistory::new();
    let mut journal = SentPackets::new(2);
    let mut recovery = PathRecovery::new(
        RttEstimator::new(Duration::from_millis(20)),
        Duration::from_millis(1),
    );
    let phase = ProbePhase::Confirmed {
        max_ack_delay: Duration::ZERO,
    };
    let timers = |journal: &SentPackets| RecoveryTimers {
        application_data: SpaceTimers::from_journal(journal, None),
        ..RecoveryTimers::default()
    };

    let first_at = exchange_ping(sender, receiver, (tx, rx), first, previous, epoch).await;
    journal
        .record_ack_eliciting_send(SentPacket {
            number: first,
            sent_at: first_at,
        })
        .unwrap();
    assert_eq!(history.record(first), AckAdmission::New);
    let armed = recovery
        .next_deadline(timers(&journal), epoch.elapsed(), phase)
        .unwrap();
    assert_eq!(
        (armed.space, armed.action),
        (PacketNumberSpace::ApplicationData, RecoveryAction::Probe)
    );
    let interval = Duration::from_millis(60);
    assert_eq!(armed.at, first_at + interval);

    // The peer received the first PING but withholds its ACK until the probe.
    // Wait with the native reactor, not by moving the model's clock forward.
    sleep_until(epoch + armed.at).await;
    assert!(epoch.elapsed() >= armed.at);
    assert!(journal.outstanding().map(|p| p.number).eq([first]));

    let probe_at = exchange_ping(sender, receiver, (tx, rx), probe, first, epoch).await;
    journal
        .record_ack_eliciting_send(SentPacket {
            number: probe,
            sent_at: probe_at,
        })
        .unwrap();
    recovery.probe_sent();
    assert_eq!(history.record(probe), AckAdmission::New);
    let backed_off = recovery
        .next_deadline(timers(&journal), epoch.elapsed(), phase)
        .unwrap();
    assert_eq!(backed_off.action, RecoveryAction::Probe);
    assert_eq!(backed_off.at, probe_at + interval * 2);

    let mut input = [0; 128];
    let ack = exchange_ack(
        sender,
        receiver,
        (tx, rx),
        &history,
        (first, VarInt::ZERO),
        Some(previous),
        &mut input,
    )
    .await;
    let received_at = epoch.elapsed();
    let mut expected = [first, probe].into_iter();
    let result = recovery
        .receive_ack(
            &mut journal,
            ack.ranges(),
            AckEvent {
                now: received_at,
                received_at,
                ack_delay: Duration::ZERO,
                delay_policy: AckDelayPolicy::Ignore,
                peer_validated_local_address: true,
            },
            |sent| assert_eq!(Some(sent.number), expected.next()),
            |_, _| panic!("PTO is not evidence that the first packet was lost"),
        )
        .unwrap();
    assert_eq!(expected.next(), None);
    assert_eq!(result.sample.unwrap().elapsed(), received_at - probe_at);
    assert_eq!(journal.outstanding().len(), 0);
    assert_eq!(
        recovery.next_deadline(
            RecoveryTimers {
                application_data: result.timers,
                ..RecoveryTimers::default()
            },
            epoch.elapsed(),
            phase,
        ),
        None
    );
}

pub(super) async fn exchange_ping(
    sender: &Peer<'_>,
    receiver: &Peer<'_>,
    (tx, rx): (&impl UdpSocket, &impl UdpSocket),
    number: PacketNumber,
    largest: PacketNumber,
    epoch: Instant,
) -> Duration {
    let header = ShortHeader::new(receiver.source, PacketNumberWidth::Two, false, false).unwrap();
    let mut datagram = [0; 128];
    // PING (0x01) with one PADDING byte for the header-protection sample.
    datagram[header.payload_offset()] = 1;
    let size = seal_v1_short_in_place(
        &header,
        number,
        2,
        &mut datagram,
        &RustlsPacketSealer(&sender.application.as_ref().unwrap().local),
    )
    .unwrap();
    let sent_at = epoch.elapsed();
    tx.send_to(&datagram[..size], rx.local_addr().unwrap())
        .await
        .unwrap();
    let packet = rx.recv_from(&mut datagram).await.unwrap();
    assert!(!packet.truncated);
    let opened = open_v1_short(
        &mut datagram[..packet.len],
        receiver.source.len(),
        Some(largest),
        false,
        &RustlsPacketOpener(&receiver.application.as_ref().unwrap().remote),
    )
    .unwrap();
    assert_eq!(opened.destination_id(), receiver.source);
    assert_eq!(opened.number(), number);
    assert_eq!(
        FrameRef::parse(opened.payload()),
        Ok((FrameRef::Ping, &[0][..]))
    );
    sent_at
}

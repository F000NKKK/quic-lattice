#![cfg(any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc"))]

use quic_lattice_platform::packet::{OpenLongPacketError, RustlsPacketOpener, open_v1_long};
use quic_lattice_wire::{FrameRef, V1PacketKind};
use tls_lattice::rustls::{
    crypto,
    quic::{Side, v1_initial_keys},
};

fn hex(bytes: &str) -> Vec<u8> {
    let digits: Vec<_> = bytes.bytes().filter(u8::is_ascii_hexdigit).collect();
    let (pairs, rest) = digits.as_chunks::<2>();
    assert!(rest.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn keys_for(side: Side) -> tls_lattice::rustls::quic::Keys {
    #[cfg(feature = "tls-rustls-ring")]
    #[allow(deprecated)]
    let provider = crypto::ring::default_provider();
    #[cfg(all(not(feature = "tls-rustls-ring"), feature = "tls-rustls-aws-lc"))]
    let provider = crypto::aws_lc_rs::default_provider();
    v1_initial_keys(&provider, &hex("8394c8f03e515708"), side).unwrap()
}

fn keys() -> tls_lattice::rustls::quic::Keys {
    keys_for(Side::Client)
}

fn server_initial() -> Vec<u8> {
    // RFC 9001 Appendix A.3.
    hex(
        "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a
        5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3
        dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84
        022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4
        2158407dd074ee",
    )
}

#[test]
fn opens_the_rfc_server_initial_and_leaves_the_following_packet_untouched() {
    let keys = keys();
    let mut datagram = server_initial();
    let next = server_initial();
    datagram.extend_from_slice(&next);
    let (packet, remaining) =
        open_v1_long(&mut datagram, None, &RustlsPacketOpener(&keys.remote)).unwrap();
    assert_eq!(packet.kind(), V1PacketKind::Initial);
    assert_eq!(packet.number().get(), 1);
    assert_eq!(
        packet.header(),
        &hex("c1000000010008f067a5502a4262b50040750001")
    );
    assert_eq!(remaining, next);
    let (FrameRef::Ack(_), tail) = FrameRef::parse(packet.payload()).unwrap() else {
        panic!("expected ACK")
    };
    let (FrameRef::Crypto { offset, data }, remaining) = FrameRef::parse(tail).unwrap() else {
        panic!("expected CRYPTO")
    };
    assert_eq!(offset.get(), 0);
    assert_eq!(data.len(), 90);
    assert_eq!(&data[..4], &[0x02, 0x00, 0x00, 0x56]);
    assert!(remaining.is_empty());
}

#[test]
fn refuses_the_wrong_direction_and_does_not_read_a_sample_from_the_next_packet() {
    let keys = keys();
    let mut original = server_initial();
    assert!(matches!(
        open_v1_long(&mut original, None, &RustlsPacketOpener(&keys.local)),
        Err(OpenLongPacketError::Protection(_))
    ));
    let mut short = server_initial();
    short[17] = 4;
    let before = short.clone();
    assert!(matches!(
        open_v1_long(&mut short, None, &RustlsPacketOpener(&keys.remote)),
        Err(OpenLongPacketError::ShortSample)
    ));
    assert_eq!(short, before);
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn receives_protected_initial_over_native_udp_and_detects_retransmission() {
    use async_lattice::native::Runtime;
    use quic_lattice_model::AckHistory;
    use quic_lattice_platform::packet::{ReceivedLongPacket, receive_v1_long};
    use std::time::{Duration, Instant};
    use transport_lattice::{
        NativeProvider,
        platform::{UdpBind, UdpSocket},
    };

    let mut runtime = Runtime::new().unwrap();
    let provider = NativeProvider::new(runtime.handle().reactor().clone());
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(3), async {
            let local = "127.0.0.1:0".parse().unwrap();
            let receiver = UdpBind::bind(&provider, local).await.unwrap();
            let sender = UdpBind::bind(&provider, local).await.unwrap();
            let address = receiver.local_addr().unwrap();
            let source = sender.local_addr().unwrap();
            let keys = keys();
            let opener = RustlsPacketOpener(&keys.remote);
            let mut history = AckHistory::<4>::new();
            let mut datagram = [0; 320];
            let len = seal_server_initial(&mut datagram);
            let datagram = &datagram[..len];
            sender.send_to(datagram, address).await.unwrap();
            let tiny = receiver.recv_from(&mut [0; 32]).await.unwrap();
            assert_eq!(tiny.peer, source);
            assert!(tiny.truncated);

            let mut received = [0; 320];
            for first_delivery in [true, false] {
                sender.send_to(datagram, address).await.unwrap();
                let meta = receiver.recv_from(&mut received).await.unwrap();
                assert_eq!(meta.peer, source);
                assert!(!meta.truncated);
                assert_eq!(meta.len, datagram.len());
                let (packet, tail) =
                    receive_v1_long(&mut received[..meta.len], &mut history, &opener).unwrap();
                match (packet, first_delivery) {
                    (ReceivedLongPacket::New(packet), true) => assert_eq!(packet.number().get(), 1),
                    (ReceivedLongPacket::Duplicate, false) => {}
                    _ => panic!("unexpected admission"),
                }
                assert!(tail.is_empty());
            }
            assert_eq!(history.ranges().len(), 1);
        })
        .unwrap();
}

fn seal_server_initial(output: &mut [u8]) -> usize {
    use quic_lattice_model::{PacketNumber, PacketNumberWidth};
    use quic_lattice_platform::packet::{RustlsPacketSealer, seal_v1_long};
    use quic_lattice_wire::V1LongPrefix;

    let plain = hex("02000000000600405a020000560303ee
        fce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200
        130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d10
        81287c834d5311bcf32bb9da1a002b00020304");
    let keys = keys_for(Side::Server);
    let source = hex("f067a5502a4262b5");
    let prefix = V1LongPrefix::new(V1PacketKind::Initial, &[], &source, &[]).unwrap();
    seal_v1_long(
        &prefix,
        PacketNumber::new(1).unwrap(),
        PacketNumberWidth::Two,
        &plain,
        output,
        &RustlsPacketSealer(&keys.local),
    )
    .unwrap()
}

#[test]
fn sender_matches_the_rfc_vector_and_leaves_output_suffix_untouched() {
    let mut buffer = [0x55; 192];
    let len = seal_server_initial(&mut buffer);
    assert_eq!(&buffer[..len], server_initial());
    assert!(buffer[len..].iter().all(|&b| b == 0x55));
}

#[test]
fn sender_preflights_lengths_without_clobbering_output() {
    use quic_lattice_model::{PacketNumber, PacketNumberWidth};
    use quic_lattice_platform::packet::{RustlsPacketSealer, SealLongPacketError, seal_v1_long};
    use quic_lattice_wire::{V1LongPrefix, V1PrefixWriteError};

    let keys = keys_for(Side::Server);
    let seal = RustlsPacketSealer(&keys.local);
    let number = PacketNumber::new(1).unwrap();
    let prefix = V1LongPrefix::new(V1PacketKind::Initial, &[], &[1; 8], &[]).unwrap();
    let mut buffer = [0x55; 35];
    assert!(matches!(
        seal_v1_long(
            &prefix,
            number,
            PacketNumberWidth::One,
            &[],
            &mut buffer,
            &seal
        ),
        Err(SealLongPacketError::ShortSample)
    ));
    assert!(matches!(
        seal_v1_long(
            &prefix,
            number,
            PacketNumberWidth::Four,
            &[0; 20],
            &mut buffer,
            &seal
        ),
        Err(SealLongPacketError::ShortOutput)
    ));
    assert_eq!(buffer, [0x55; 35]);
    assert!(matches!(
        V1LongPrefix::new(V1PacketKind::Handshake, &[], &[], &[1]),
        Err(V1PrefixWriteError::UnexpectedToken)
    ));
    assert!(matches!(
        V1LongPrefix::new(V1PacketKind::Initial, &[1; 21], &[], &[]),
        Err(V1PrefixWriteError::ConnectionIdTooLong)
    ));
}

#[test]
fn sender_accepts_each_packet_number_width_across_ciphertext_lengths() {
    use quic_lattice_model::{PacketNumber, PacketNumberWidth::*};
    use quic_lattice_platform::packet::{RustlsPacketSealer, seal_v1_long};
    use quic_lattice_wire::V1LongPrefix;

    let keys = keys_for(Side::Server);
    let client = keys_for(Side::Client);
    let prefix = V1LongPrefix::new(V1PacketKind::Initial, &[], &[1; 8], &[1, 2, 3]).unwrap();
    let mut buffer = [0x55; 200];
    let mut largest = None;
    for (index, width) in [One, Two, Three, Four].into_iter().enumerate() {
        let n = PacketNumber::new(256 + index as u64).unwrap();
        let data = &[1; 50][..46 + index];
        let size = seal_v1_long(
            &prefix,
            n,
            width,
            data,
            &mut buffer,
            &RustlsPacketSealer(&keys.local),
        )
        .unwrap();
        let (packet, remains) = open_v1_long(
            &mut buffer[..size],
            largest.or(PacketNumber::new(255)),
            &RustlsPacketOpener(&client.remote),
        )
        .unwrap();
        assert_eq!(packet.number(), n);
        assert_eq!(packet.payload(), data);
        assert!(remains.is_empty());
        largest = Some(n);
    }
}

#[test]
fn admits_the_next_coalesced_packet_in_its_original_storage() {
    use quic_lattice_model::AckHistory;
    use quic_lattice_platform::packet::{ReceivedLongPacket, V1LongPacketMut};

    let mut storage = [0; 320];
    let (datagram, _) = storage.split_at_mut(300);
    let first_len = seal_server_initial(datagram);
    let second_len = seal_server_initial(&mut datagram[first_len..]);
    let reference = server_initial();
    let (packet, remaining) =
        V1LongPacketMut::split(&mut datagram[..first_len + second_len]).unwrap();
    assert_eq!(packet.kind(), V1PacketKind::Initial);
    let mut received = AckHistory::<4>::new();
    let sender = keys_for(Side::Server);
    // In this fixture, the receiving side attempts the first packet with
    // the opposite direction's keys. It must not consume the next packet.
    assert!(matches!(
        packet.receive(&mut received, &RustlsPacketOpener(&sender.remote)),
        Err(OpenLongPacketError::Protection(_))
    ));
    assert!(received.ranges().is_empty());
    assert_eq!(remaining, reference);
    let (view, _) = quic_lattice_wire::V1PacketRef::parse(remaining).unwrap();
    let address = remaining.as_ptr().wrapping_add(view.protected_offset() + 2);
    let (packet, tail) = V1LongPacketMut::split(remaining).unwrap();
    let receiver = keys_for(Side::Client);
    let ReceivedLongPacket::New(plain) = packet
        .receive(&mut received, &RustlsPacketOpener(&receiver.remote))
        .unwrap()
    else {
        panic!("expected the untouched second packet")
    };
    assert!(tail.is_empty());
    assert_eq!(plain.payload().as_ptr(), address);
    assert_eq!(plain.number().get(), 1);
    assert_eq!(received.ranges().len(), 1);
}

#[test]
fn routes_a_coalesced_long_packet_to_the_matching_destination_only() {
    use quic_lattice_model::{AckHistory, PacketNumber, PacketNumberWidth};
    use quic_lattice_platform::packet::{
        ReceivedLongPacket, RustlsPacketSealer, V1LongPacketMut, seal_v1_long,
    };
    use quic_lattice_wire::V1LongPrefix;

    let sender = keys_for(Side::Server);
    let receiver = keys_for(Side::Client);
    let seal = RustlsPacketSealer(&sender.local);
    let opener = RustlsPacketOpener(&receiver.remote);
    let mut buffer = [0; 320];
    let write = |destination, number, output: &mut [u8]| {
        let prefix = V1LongPrefix::new(V1PacketKind::Initial, destination, b"peer", &[]).unwrap();
        seal_v1_long(
            &prefix,
            PacketNumber::new(number).unwrap(),
            PacketNumberWidth::Two,
            &[0; 12],
            output,
            &seal,
        )
        .unwrap()
    };
    let other_len = write(b"other", 1, &mut buffer);
    let local_len = write(b"local", 4, &mut buffer[other_len..]);
    let original = buffer;
    let tail_addr = buffer.as_ptr().wrapping_add(other_len);
    let (other, tail) =
        V1LongPacketMut::split_for_destination(&mut buffer[..other_len + local_len], b"local")
            .unwrap();
    assert!(other.is_none());
    assert_eq!(tail.as_ptr(), tail_addr);
    assert_eq!(tail, &original[other_len..other_len + local_len]);
    let (local, tail) = V1LongPacketMut::split_for_destination(tail, b"local").unwrap();
    assert!(tail.is_empty());
    let mut history = AckHistory::<4>::new();
    let ReceivedLongPacket::New(plain) = local.unwrap().receive(&mut history, &opener).unwrap()
    else {
        panic!("matching packet should be fresh");
    };
    assert_eq!(plain.number().get(), 4);
    assert_eq!(history.ranges()[0].smallest, 4);
    assert_eq!(history.ranges()[0].largest, 4);
    assert_eq!(&buffer[..other_len], &original[..other_len]);
}

#[test]
fn routed_long_prefix_keeps_one_exact_id_for_the_rest_of_the_datagram() {
    use quic_lattice_model::{AckHistory, LocalConnectionIds, PacketNumber, PacketNumberWidth};
    use quic_lattice_platform::packet::{ReceivedLongPacket, RustlsPacketSealer, seal_v1_long};
    use quic_lattice_platform::routing::route_existing_v1_long;
    use quic_lattice_wire::{V1LongPrefix, V1PacketRef};

    let sender = keys_for(Side::Server);
    let receiver = keys_for(Side::Client);
    let seal = RustlsPacketSealer(&sender.local);
    let opener = RustlsPacketOpener(&receiver.remote);
    let mut routes = LocalConnectionIds::<_, 5>::new(2).unwrap();
    routes.register(*b"local", 1).unwrap();
    routes.register(*b"alias", 1).unwrap();
    let mut bytes = [0; 320];
    let write = |destination, number, output: &mut [u8]| {
        let prefix = V1LongPrefix::new(V1PacketKind::Initial, destination, b"peer", &[]).unwrap();
        seal_v1_long(
            &prefix,
            PacketNumber::new(number).unwrap(),
            PacketNumberWidth::Two,
            &[0; 12],
            output,
            &seal,
        )
        .unwrap()
    };
    let first = write(b"local", 1, &mut bytes);
    let alias = write(b"alias", 2, &mut bytes[first..]) + first;
    let end = write(b"local", 3, &mut bytes[alias..]) + alias;
    let original = bytes;
    let base = bytes.as_ptr();
    let last_offset = V1PacketRef::parse(&bytes[alias..end])
        .unwrap()
        .0
        .protected_offset();
    let routed = route_existing_v1_long(&routes, &mut bytes[..end], false)
        .unwrap()
        .unwrap();
    assert_eq!(routed.route, &1);
    assert_eq!(routed.destination, b"local");
    assert_eq!(routed.remaining.as_ptr(), base.wrapping_add(first));
    assert_eq!(routed.remaining, &original[first..end]);
    let (first_packet, mut tail) = routed.into_packets();
    let mut history = AckHistory::<4>::new();
    assert!(matches!(
        first_packet.receive(&mut history, &opener).unwrap(),
        ReceivedLongPacket::New(_)
    ));
    use quic_lattice_platform::routing::RoutedLongTailStep;
    assert!(matches!(
        tail.next_long().unwrap(),
        RoutedLongTailStep::DifferentDestination
    ));
    let RoutedLongTailStep::Packet(next) = tail.next_long().unwrap() else {
        panic!("same-ID tail packet must reach the receive space");
    };
    assert!(tail.is_empty());
    assert!(matches!(
        tail.next_long().unwrap(),
        RoutedLongTailStep::NoLongPacket
    ));
    let ReceivedLongPacket::New(next) = next.receive(&mut history, &opener).unwrap() else {
        panic!("same-ID tail packet must reach the receive space exactly once");
    };
    assert_eq!(next.number().get(), 3);
    assert_eq!(
        next.payload().as_ptr(),
        base.wrapping_add(alias + last_offset + 2)
    );
    assert_eq!(history.ranges().len(), 2);
    assert_eq!(&bytes[first..alias], &original[first..alias]);
}

#[test]
fn first_client_initial_opens_inline_only_after_policy_allows_it() {
    use quic_lattice_model::{PacketNumber, PacketNumberWidth, V1_MIN_DATAGRAM_BYTES};
    use quic_lattice_platform::packet::{RustlsPacketSealer, seal_v1_long};
    use quic_lattice_platform::routing::{OpenClientInitialError, open_first_client_initial};
    use quic_lattice_wire::{V1LongPrefix, V1PacketRef};

    #[cfg(feature = "tls-rustls-ring")]
    #[allow(deprecated)]
    let provider = crypto::ring::default_provider();
    #[cfg(all(not(feature = "tls-rustls-ring"), feature = "tls-rustls-aws-lc"))]
    let provider = crypto::aws_lc_rs::default_provider();

    let dcid = b"test-dcid";
    let client_keys = v1_initial_keys(&provider, dcid, Side::Client).unwrap();
    let prefix = V1LongPrefix::new(V1PacketKind::Initial, dcid, b"test-scid", b"token").unwrap();
    let mut original = [0; V1_MIN_DATAGRAM_BYTES];
    let len = seal_v1_long(
        &prefix,
        PacketNumber::new(37).unwrap(),
        PacketNumberWidth::Two,
        &[1; 32],
        &mut original,
        &RustlsPacketSealer(&client_keys.local),
    )
    .unwrap();
    original[len..].fill(0xa5);
    let mut datagram = original;
    let mut no_suites = provider.clone();
    no_suites.cipher_suites.clear();
    assert!(
        open_first_client_initial(&mut datagram, false, &no_suites, |_| None::<()>)
            .unwrap()
            .is_none()
    );
    assert_eq!(datagram, original);
    assert!(matches!(
        open_first_client_initial(&mut datagram, false, &no_suites, |_| Some(())),
        Err(OpenClientInitialError::Keys(_))
    ));
    assert_eq!(datagram, original);

    let allow = |header: V1PacketRef<'_>| {
        assert_eq!(header.destination_id(), dcid);
        assert_eq!(header.source_id(), b"test-scid");
        assert_eq!(header.initial_token(), Some(&b"token"[..]));
        Some(17)
    };
    datagram[len - 1] ^= 1;
    assert!(matches!(
        open_first_client_initial(&mut datagram, false, &provider, allow),
        Err(OpenClientInitialError::Packet(
            OpenLongPacketError::Protection(_)
        ))
    ));
    assert_eq!(datagram[len..], original[len..]);

    datagram = original;
    let base = datagram.as_ptr();
    let opened = open_first_client_initial(&mut datagram, false, &provider, allow)
        .unwrap()
        .unwrap();
    let (packet, remaining, _, context) = opened.into_parts();
    assert_eq!(context, 17);
    assert_eq!(packet.number().get(), 37);
    assert_eq!(packet.header().as_ptr(), base);
    assert_eq!(packet.payload(), &[1; 32]);
    assert_eq!(remaining.as_ptr(), base.wrapping_add(len));
    assert_eq!(remaining, &original[len..]);
}

#[test]
fn handshake_slots_reject_before_keys_and_reclaim_on_every_exit() {
    use async_lattice::runtime::semaphore::TryAcquireError;
    use quic_lattice_model::{PacketNumber, PacketNumberWidth, V1_MIN_DATAGRAM_BYTES};
    use quic_lattice_platform::packet::{RustlsPacketSealer, seal_v1_long};
    use quic_lattice_platform::routing::{
        ClientInitialError, InitialAdmissionError, InitialDatagram, InitialHandshakeSlots,
        InitialPath, OpenClientInitialError, OriginalInitialRoutes, RoutedInitial,
        RoutedInitialMut,
    };
    use quic_lattice_wire::V1LongPrefix;
    use std::time::{Duration, Instant};

    #[cfg(feature = "tls-rustls-ring")]
    #[allow(deprecated)]
    let provider = crypto::ring::default_provider();
    #[cfg(all(not(feature = "tls-rustls-ring"), feature = "tls-rustls-aws-lc"))]
    let provider = crypto::aws_lc_rs::default_provider();

    let dcid = b"test-dcid";
    let keys = v1_initial_keys(&provider, dcid, Side::Client).unwrap();
    let prefix = V1LongPrefix::new(V1PacketKind::Initial, dcid, b"client00", &[]).unwrap();
    let mut original = [0; V1_MIN_DATAGRAM_BYTES];
    let len = seal_v1_long(
        &prefix,
        PacketNumber::new(1).unwrap(),
        PacketNumberWidth::Two,
        &[0; 32],
        &mut original,
        &RustlsPacketSealer(&keys.local),
    )
    .unwrap();

    let slots = InitialHandshakeSlots::new(1);
    let mut first = original;
    let pending = slots
        .try_open(&mut first, false, &provider, |_| Some(1))
        .unwrap()
        .unwrap();
    let (_, _, _, pending) = pending.into_parts();
    assert_eq!(*pending.context(), 1);
    let mut next = original;
    assert!(matches!(
        slots.try_open(&mut next, true, &provider, |_| Some(())),
        Err(InitialAdmissionError::Initial(
            OpenClientInitialError::Framing(ClientInitialError::Truncated)
        ))
    ));
    assert!(matches!(
        slots.try_open(&mut next, false, &provider, |_| -> Option<()> {
            panic!("full")
        }),
        Err(InitialAdmissionError::Capacity(TryAcquireError::NoPermits))
    ));
    let path = InitialPath {
        local: "127.0.0.1:443".parse().unwrap(),
        peer: "127.0.0.1:4242".parse().unwrap(),
    };
    let other_path = InitialPath {
        peer: "127.0.0.1:4243".parse().unwrap(),
        ..path
    };
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let mut routes = OriginalInitialRoutes::new(1, 1);
    routes.register(path, dcid, now, deadline, 9).unwrap();
    let meta = InitialDatagram {
        path,
        now,
        truncated: false,
    };
    let no_policy =
        |_: quic_lattice_wire::V1PacketRef<'_>| -> Option<()> { panic!("no fresh admission") };
    let original_buffer = next.as_ptr();
    let routed = slots
        .try_route_or_open(&routes, &mut next, meta, &provider, no_policy)
        .unwrap();
    let RoutedInitial::Existing(routed) = routed else {
        panic!("pending route bypasses full slots")
    };
    assert_eq!(*routed.context, 9);
    assert_eq!(routed.remaining.as_ptr(), original_buffer.wrapping_add(len));
    assert!(matches!(
        slots.try_route_or_open(
            &routes,
            &mut next,
            InitialDatagram {
                now: deadline,
                ..meta
            },
            &provider,
            no_policy
        ),
        Ok(RoutedInitial::Expired)
    ));
    let other = InitialDatagram {
        path: other_path,
        ..meta
    };
    assert!(matches!(
        slots.try_route_or_open(&routes, &mut next, other, &provider, no_policy),
        Err(InitialAdmissionError::Capacity(TryAcquireError::NoPermits))
    ));
    assert_eq!(next, original);
    let mut owners = OriginalInitialRoutes::new(1, 1);
    owners.register(path, dcid, now, deadline, pending).unwrap();
    let mut followup = [0; V1_MIN_DATAGRAM_BYTES];
    let followup_len = seal_v1_long(
        &prefix,
        PacketNumber::new(2).unwrap(),
        PacketNumberWidth::Two,
        &[0; 32],
        &mut followup,
        &RustlsPacketSealer(&keys.local),
    )
    .unwrap();
    let mut damaged = followup;
    damaged[followup_len - 1] ^= 1;
    let RoutedInitialMut::Existing(packet) = slots
        .try_route_or_open_mut(&mut owners, &mut damaged, meta, &provider, no_policy)
        .unwrap()
    else {
        panic!("damaged bytes must still route to the existing state");
    };
    let owner = packet.context;
    assert!(
        packet
            .packet
            .open(PacketNumber::new(1), &RustlsPacketOpener(&keys.local))
            .is_err()
    );
    assert_eq!(*owner.context(), 1);
    let RoutedInitialMut::Existing(packet) = slots
        .try_route_or_open_mut(&mut owners, &mut followup, meta, &provider, no_policy)
        .unwrap()
    else {
        panic!("verified follow-up must use the same pending state");
    };
    let owner = packet.context;
    let opened = packet
        .packet
        .open(PacketNumber::new(1), &RustlsPacketOpener(&keys.local))
        .unwrap();
    assert_eq!(opened.number().get(), 2);
    *owner.context_mut() += 1;
    assert_eq!(owners.next_deadline(), Some(deadline));
    assert!(matches!(
        slots.try_route_or_open(&owners, &mut next, other, &provider, no_policy),
        Err(InitialAdmissionError::Capacity(TryAcquireError::NoPermits))
    ));
    assert!(matches!(
        slots.try_route_or_open_mut(
            &mut owners,
            &mut next,
            InitialDatagram {
                now: deadline,
                ..meta
            },
            &provider,
            no_policy
        ),
        Ok(RoutedInitialMut::Expired)
    ));
    assert!(matches!(
        slots.try_route_or_open_mut(&mut owners, &mut next, other, &provider, no_policy),
        Err(InitialAdmissionError::Capacity(TryAcquireError::NoPermits))
    ));
    assert_eq!(next, original);
    let pending = owners
        .take_pending(path, dcid, now, |owner| *owner.context() == 2)
        .unwrap();
    assert!(
        matches!(
            slots.try_route_or_open(&owners, &mut next, other, &provider, no_policy),
            Err(InitialAdmissionError::Capacity(TryAcquireError::NoPermits))
        ),
        "transfer keeps the slot until the receiving owner consumes it"
    );
    assert_eq!(pending.into_context(), 2);
    let RoutedInitialMut::New(fresh) = slots
        .try_route_or_open_mut(&mut owners, &mut next, other, &provider, |_| Some(3))
        .unwrap()
    else {
        panic!("miss can acquire and verify a fresh packet");
    };
    assert_eq!(*fresh.into_parts().3.context(), 3);
    next = original;
    let expired = slots
        .try_open(&mut next, false, &provider, |_| Some(2))
        .unwrap()
        .unwrap()
        .into_parts()
        .3;
    owners.register(path, dcid, now, deadline, expired).unwrap();
    assert!(matches!(
        owners.take_pending(path, dcid, deadline, |_| true),
        Err(quic_lattice_platform::routing::TakeInitialRouteError::Expired)
    ));
    assert_eq!(owners.evict_expired(deadline), 1);
    next = original;
    assert!(matches!(
        slots.try_route_or_open(&routes, &mut next, other, &provider, |_| None::<()>),
        Ok(RoutedInitial::Refused)
    ));
    assert_eq!(next, original);

    assert!(
        slots
            .try_open(&mut next, false, &provider, |_| None::<()>)
            .unwrap()
            .is_none()
    );
    let mut missing_keys = provider.clone();
    missing_keys.cipher_suites.clear();
    assert!(matches!(
        slots.try_open(&mut next, false, &missing_keys, |_| Some(())),
        Err(InitialAdmissionError::Initial(
            OpenClientInitialError::Keys(_)
        ))
    ));
    next[len - 1] ^= 1;
    assert!(matches!(
        slots.try_open(&mut next, false, &provider, |_| Some(())),
        Err(InitialAdmissionError::Initial(
            OpenClientInitialError::Packet(_)
        ))
    ));
    next = original;
    drop(
        slots
            .try_open(&mut next, false, &provider, |_| Some(()))
            .unwrap()
            .unwrap(),
    );
    slots.close();
    next = original;
    assert!(matches!(
        slots.try_open(&mut next, false, &provider, |_| -> Option<()> {
            panic!("closed")
        }),
        Err(InitialAdmissionError::Capacity(TryAcquireError::Closed))
    ));
    assert_eq!(next, original);
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[test]
fn idle_initial_timer_returns_the_only_admission_slot_without_another_packet() {
    use async_lattice::{native::Runtime, runtime::semaphore::TryAcquireError};
    use quic_lattice_model::{PacketNumber, PacketNumberWidth, V1_MIN_DATAGRAM_BYTES};
    use quic_lattice_platform::{
        packet::{RustlsPacketSealer, seal_v1_long},
        routing::{
            InitialAdmissionError, InitialHandshakeSlots, InitialPath, OriginalInitialRoutes,
        },
    };
    use quic_lattice_wire::V1LongPrefix;
    use std::time::{Duration, Instant};

    #[cfg(feature = "tls-rustls-ring")]
    #[allow(deprecated)]
    let provider = crypto::ring::default_provider();
    #[cfg(all(not(feature = "tls-rustls-ring"), feature = "tls-rustls-aws-lc"))]
    let provider = crypto::aws_lc_rs::default_provider();

    let mut runtime = Runtime::new().unwrap();
    let reactor = runtime.handle().reactor().clone();
    let slots = InitialHandshakeSlots::new(1);
    let id = b"original";
    let header = V1LongPrefix::new(V1PacketKind::Initial, id, b"client00", &[]).unwrap();
    let keys = v1_initial_keys(&provider, id, Side::Client).unwrap();
    let mut original = [0; V1_MIN_DATAGRAM_BYTES];
    seal_v1_long(
        &header,
        PacketNumber::new(0).unwrap(),
        PacketNumberWidth::Two,
        &[0; 32],
        &mut original,
        &RustlsPacketSealer(&keys.local),
    )
    .unwrap();
    let mut first = original;
    let pending = slots
        .try_open(&mut first, false, &provider, |_| Some(1))
        .unwrap()
        .unwrap()
        .into_parts()
        .3;
    let path = InitialPath {
        local: "[::1]:853".parse().unwrap(),
        peer: "[::1]:12345".parse().unwrap(),
    };
    let now = Instant::now();
    let due = now + Duration::from_millis(20);
    let mut routes = OriginalInitialRoutes::new(1, 1);
    routes.register(path, id, now, due, pending).unwrap();
    let mut next = original;
    assert!(matches!(
        slots.try_open(&mut next, false, &provider, |_| Some(2)),
        Err(InitialAdmissionError::Capacity(TryAcquireError::NoPermits))
    ));
    assert_eq!(next, original);
    runtime
        .block_on_until(now + Duration::from_secs(5), async {
            let armed = routes.next_deadline().unwrap();
            assert_eq!(armed, due);
            reactor.sleep_until(armed).await;
            assert_eq!(routes.evict_expired(Instant::now()), 1);
            assert_eq!(routes.next_deadline(), None);
        })
        .unwrap();
    let reopened = slots
        .try_open(&mut next, false, &provider, |_| Some(2))
        .unwrap()
        .unwrap();
    assert_eq!(reopened.into_parts().3.into_context(), 2);
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn dispatches_native_udp_first_initial_then_reuses_the_pending_connection() {
    use async_lattice::native::Runtime;
    use quic_lattice_model::{AckHistory, PacketNumber, PacketNumberWidth, V1_MIN_DATAGRAM_BYTES};
    use quic_lattice_platform::{
        packet::{ReceivedLongPacket, RustlsPacketSealer, seal_v1_long},
        routing::{
            InitialDatagram, InitialHandshakeSlots, InitialPath, OriginalInitialRoutes,
            RoutedInitialMut,
        },
    };
    use quic_lattice_wire::{V1LongPrefix, V1PacketRef};
    use std::time::{Duration, Instant};
    use transport_lattice::{
        NativeProvider,
        platform::{UdpBind, UdpSocket},
    };

    #[cfg(feature = "tls-rustls-ring")]
    #[allow(deprecated)]
    let crypto = crypto::ring::default_provider();
    #[cfg(all(not(feature = "tls-rustls-ring"), feature = "tls-rustls-aws-lc"))]
    let crypto = crypto::aws_lc_rs::default_provider();

    let mut runtime = Runtime::new().unwrap();
    let provider = NativeProvider::new(runtime.handle().reactor().clone());
    let deadline = Instant::now() + Duration::from_secs(3);
    runtime
        .block_on_until(deadline, async {
            let local = "127.0.0.1:0".parse().unwrap();
            let receiver = UdpBind::bind(&provider, local).await.unwrap();
            let sender = UdpBind::bind(&provider, local).await.unwrap();
            let local = receiver.local_addr().unwrap();
            let peer = sender.local_addr().unwrap();
            let path = InitialPath { local, peer };
            let id = b"original";
            let keys = v1_initial_keys(&crypto, id, Side::Client).unwrap();
            let prefix = V1LongPrefix::new(V1PacketKind::Initial, id, b"client00", &[]).unwrap();
            let slots = InitialHandshakeSlots::new(1);
            let mut routes = OriginalInitialRoutes::new(1, 1);
            let mut send = [0; V1_MIN_DATAGRAM_BYTES];
            let mut received = [0; V1_MIN_DATAGRAM_BYTES];
            for (packet_count, n) in [1, 1, 2].into_iter().enumerate() {
                send.fill(0);
                seal_v1_long(
                    &prefix,
                    PacketNumber::new(n).unwrap(),
                    PacketNumberWidth::Two,
                    &[0; 32],
                    &mut send,
                    &RustlsPacketSealer(&keys.local),
                )
                .unwrap();
                sender.send_to(&send, local).await.unwrap();
                let datagram = receiver.recv_from(&mut received).await.unwrap();
                assert_eq!(datagram.peer, peer);
                let meta = InitialDatagram {
                    path: InitialPath {
                        local,
                        peer: datagram.peer,
                    },
                    now: Instant::now(),
                    truncated: datagram.truncated,
                };
                let admit = |header: V1PacketRef<'_>| {
                    assert_eq!(packet_count, 0, "continuations never go through admission");
                    assert_eq!(header.destination_id(), id);
                    Some(AckHistory::<4>::new())
                };
                let result = slots
                    .try_route_or_open_mut(
                        &mut routes,
                        &mut received[..datagram.len],
                        meta,
                        &crypto,
                        admit,
                    )
                    .unwrap();
                if packet_count == 0 {
                    let RoutedInitialMut::New(initial) = result else {
                        panic!("first disposition");
                    };
                    let (packet, _, _, mut pending) = initial.into_parts();
                    assert_eq!(packet.number().get(), n);
                    pending.context_mut().record(packet.number());
                    routes
                        .register(path, id, meta.now, deadline, pending)
                        .unwrap();
                } else {
                    let RoutedInitialMut::Existing(existing) = result else {
                        panic!("existing disposition");
                    };
                    let verified = existing
                        .packet
                        .receive(
                            existing.context.context_mut(),
                            &RustlsPacketOpener(&keys.local),
                        )
                        .unwrap();
                    match (packet_count, verified) {
                        (1, ReceivedLongPacket::Duplicate) => (),
                        (2, ReceivedLongPacket::New(packet)) => {
                            assert_eq!(packet.number().get(), n)
                        }
                        _ => panic!("incorrect packet history"),
                    }
                    assert_eq!(routes.next_deadline(), Some(deadline));
                }
            }
            let pending = routes
                .take_pending(path, id, Instant::now(), |_| true)
                .unwrap();
            assert_eq!(pending.context().ranges()[0].largest, 2);
        })
        .unwrap();
}

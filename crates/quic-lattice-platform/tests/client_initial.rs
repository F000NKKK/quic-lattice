use quic_lattice_model::{PacketNumberWidth, V1_MIN_DATAGRAM_BYTES};
use quic_lattice_platform::routing::{ClientInitialError, split_first_client_initial};
use quic_lattice_wire::{V1LongPrefix, V1PacketKind};

fn datagram(
    kind: V1PacketKind,
    destination: &[u8],
    token: &[u8],
    protected: usize,
) -> ([u8; V1_MIN_DATAGRAM_BYTES], usize) {
    let mut bytes = [0x5a; V1_MIN_DATAGRAM_BYTES];
    let prefix = V1LongPrefix::new(kind, destination, b"peer", token).unwrap();
    let width = PacketNumberWidth::One;
    let length = prefix.encoded_len(width, protected).unwrap() + protected;
    prefix.write(width, protected, &mut bytes).unwrap();
    (bytes, length)
}

#[test]
fn first_initial_uses_datagram_size_but_never_borrows_a_sample_from_the_suffix() {
    let (mut bytes, length) = datagram(V1PacketKind::Initial, b"original", b"token", 20);
    let base = bytes.as_ptr();
    let expected = bytes;
    let initial = split_first_client_initial(&mut bytes, false, |header| {
        assert_eq!(header.wire().as_ptr(), base);
        assert_eq!(header.wire().len(), length);
        assert_eq!(header.destination_id(), b"original");
        assert_eq!(header.source_id(), b"peer");
        assert_eq!(header.initial_token(), Some(b"token".as_slice()));
        header.protected_offset()
    })
    .unwrap();
    assert_eq!(initial.packet.kind(), V1PacketKind::Initial);
    assert_eq!(initial.context, length - 20);
    assert_eq!(initial.remaining.as_ptr(), base.wrapping_add(length));
    assert_eq!(initial.remaining, &expected[length..]);

    let (mut bytes, _) = datagram(V1PacketKind::Initial, b"original", b"", 19);
    let original = bytes;
    assert!(matches!(
        split_first_client_initial(&mut bytes, false, |_| panic!("incomplete sample")),
        Err(ClientInitialError::ShortSample)
    ));
    assert_eq!(bytes, original);
}

#[test]
fn first_initial_refusals_do_not_call_admission_or_mutate_bytes() {
    for (kind, id, actual_len, truncated, expected) in [
        (
            V1PacketKind::Initial,
            b"original".as_slice(),
            1200,
            true,
            ClientInitialError::Truncated,
        ),
        (
            V1PacketKind::Initial,
            b"original",
            1199,
            false,
            ClientInitialError::DatagramTooSmall,
        ),
        (
            V1PacketKind::Initial,
            b"dash",
            1200,
            false,
            ClientInitialError::DestinationTooShort,
        ),
        (
            V1PacketKind::Handshake,
            b"original",
            1200,
            false,
            ClientInitialError::NotInitial,
        ),
    ] {
        let (mut bytes, _) = datagram(kind, id, b"", 20);
        let original = bytes;
        assert!(matches!(
            split_first_client_initial(&mut bytes[..actual_len], truncated, |_| panic!("refused attempt")),
            Err(error) if error == expected
        ));
        assert_eq!(bytes, original);
    }
    let mut invalid = [0; V1_MIN_DATAGRAM_BYTES];
    assert!(matches!(
        split_first_client_initial(&mut invalid, false, |_| panic!("malformed prefix")),
        Err(ClientInitialError::Packet(_))
    ));
}

#[test]
fn original_ids_are_scoped_to_both_addresses_and_borrow_the_datagram() {
    use quic_lattice_platform::routing::{
        InitialPath, OriginalInitialRoute, OriginalInitialRoutes,
    };
    use std::time::{Duration, Instant};

    let a = InitialPath {
        local: "[::1]:443".parse().unwrap(),
        peer: "[::1]:1234".parse().unwrap(),
    };
    let b = InitialPath {
        peer: "[::1]:1235".parse().unwrap(),
        ..a
    };
    let c = InitialPath {
        local: "[::1]:8443".parse().unwrap(),
        ..a
    };
    let now = Instant::now();
    let later = now + Duration::from_secs(1);
    let id = b"original-1234567890\0";
    let mut routes = OriginalInitialRoutes::new(2, 1);
    routes.register(a, id, now, later, 10).unwrap();
    routes.register(b, id, now, later, 20).unwrap();
    let (mut bytes, length) = datagram(V1PacketKind::Initial, id, b"", 20);
    let expected = bytes;
    let base = bytes.as_ptr();
    for (path, expected_route) in [
        (a, OriginalInitialRoute::Pending(&10)),
        (b, OriginalInitialRoute::Pending(&20)),
        (c, OriginalInitialRoute::Missing),
    ] {
        let routed = routes.route(path, now, &mut bytes, false).unwrap();
        assert_eq!(routed.context, expected_route);
        assert_eq!(routed.remaining.as_ptr(), base.wrapping_add(length));
        assert_eq!(routed.remaining, &expected[length..]);
        assert_eq!(bytes, expected);
    }
    assert_eq!(
        routes.lookup(a, &id[..id.len() - 1], now),
        OriginalInitialRoute::Missing
    );
    assert!(matches!(
        routes.route(a, now, &mut bytes, true),
        Err(ClientInitialError::Truncated)
    ));
}

#[test]
fn live_original_initial_route_can_advance_in_place_without_retiring_its_alias() {
    use quic_lattice_platform::routing::{
        InitialPath, OriginalInitialRoute, OriginalInitialRoutes,
    };
    use std::time::{Duration, Instant};

    let path = InitialPath {
        local: "[::1]:853".parse().unwrap(),
        peer: "[::1]:4242".parse().unwrap(),
    };
    let other = InitialPath {
        peer: "[::1]:4243".parse().unwrap(),
        ..path
    };
    let id = b"original";
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let mut routes = OriginalInitialRoutes::new(1, 1);
    routes
        .register(path, id, now, deadline, String::from("first"))
        .unwrap();
    let (mut bytes, length) = datagram(V1PacketKind::Initial, id, b"", 20);
    let original = bytes;
    let base = bytes.as_ptr();
    for fragment in [" second", " third"] {
        let routed = routes.route_mut(path, now, &mut bytes, false).unwrap();
        let OriginalInitialRoute::Pending(state) = routed.context else {
            panic!("existing route must stay registered");
        };
        state.push_str(fragment);
        assert_eq!(routed.remaining.as_ptr(), base.wrapping_add(length));
        assert_eq!(routes.next_deadline(), Some(deadline));
    }
    assert_eq!(bytes, original);
    assert_eq!(
        routes
            .route_mut(other, now, &mut bytes, false)
            .unwrap()
            .context,
        OriginalInitialRoute::Missing
    );
    assert_eq!(
        routes
            .route_mut(path, deadline, &mut bytes, false)
            .unwrap()
            .context,
        OriginalInitialRoute::Expired
    );
    assert!(matches!(
        routes.route_mut(path, now, &mut bytes, true),
        Err(ClientInitialError::Truncated)
    ));
    assert_eq!(
        routes
            .take_pending(path, id, now, |state| state == "first second third")
            .unwrap(),
        "first second third"
    );
    assert_eq!(routes.next_deadline(), None);
}

#[test]
fn original_route_errors_and_generation_safe_expiration_are_distinct() {
    use quic_lattice_platform::routing::{
        InitialPath, OriginalInitialRoute, OriginalInitialRoutes,
        RegisterInitialRouteError as Error, TakeInitialRouteError as Take,
    };
    use std::time::{Duration, Instant};

    let a = InitialPath {
        local: "127.0.0.1:443".parse().unwrap(),
        peer: "127.0.0.1:1234".parse().unwrap(),
    };
    let b = InitialPath {
        peer: "127.0.0.1:1235".parse().unwrap(),
        ..a
    };
    let now = Instant::now();
    let first = now + Duration::from_secs(1);
    let second = first + Duration::from_secs(1);
    let id = b"original";
    let mut routes = OriginalInitialRoutes::new(2, 1);
    assert!(matches!(
        routes.register(a, b"short", now, first, 99),
        Err(Error::InvalidDestination)
    ));
    assert!(matches!(
        routes.register(a, id, now, now, 99),
        Err(Error::Expired)
    ));
    routes.register(a, id, now, first, 1).unwrap();
    assert!(matches!(
        routes.register(a, id, now, second, 2),
        Err(Error::Duplicate)
    ));
    assert!(matches!(
        routes.register(a, b"another0", now, second, 2),
        Err(Error::PathLimit)
    ));
    routes.register(b, id, now, second, 2).unwrap();
    let c = InitialPath {
        peer: "127.0.0.1:1236".parse().unwrap(),
        ..a
    };
    assert!(matches!(
        routes.register(c, id, now, second, 3),
        Err(Error::ListenerLimit)
    ));

    assert_eq!(routes.lookup(a, id, first), OriginalInitialRoute::Expired);
    assert_eq!(
        routes.take_pending(a, id, first, |_| panic!("expired route cannot be promoted")),
        Err(Take::Expired)
    );
    assert_eq!(
        routes.take_pending(c, id, first, |_| true),
        Err(Take::Missing)
    );
    assert_eq!(
        routes.lookup(b, id, first),
        OriginalInitialRoute::Pending(&2)
    );
    assert_eq!(routes.evict_expired(first), 1);
    assert_eq!(routes.lookup(a, id, first), OriginalInitialRoute::Missing);
    routes.register(a, id, first, second, 3).unwrap();
    assert!(!routes.retire(a, id, &1));
    assert_eq!(
        routes.take_pending(a, id, first, |owner| *owner == 1),
        Err(Take::StaleOwner)
    );
    assert_eq!(
        routes.take_pending(a, id, first, |owner| *owner == 3),
        Ok(3)
    );
    assert!(!routes.retire(a, id, &3));
    assert_eq!(routes.evict_expired(second), 1);
    assert_eq!(routes.evict_expired(second), 0);
}

#[test]
fn earliest_initial_deadline_follows_only_current_pending_routes() {
    use quic_lattice_platform::routing::{
        InitialPath, OriginalInitialRoutes, RegisterInitialRouteError, TakeInitialRouteError,
    };
    use std::time::{Duration, Instant};

    let a = InitialPath {
        local: "[::1]:853".parse().unwrap(),
        peer: "[::1]:10000".parse().unwrap(),
    };
    let b = InitialPath {
        peer: "[::1]:10001".parse().unwrap(),
        ..a
    };
    let now = Instant::now();
    let first = now + Duration::from_secs(1);
    let second = now + Duration::from_secs(2);
    let last = now + Duration::from_secs(3);
    let id = b"original";
    let mut routes = OriginalInitialRoutes::new(4, 2);

    assert_eq!(routes.next_deadline(), None);
    routes.register(a, id, now, last, 1).unwrap();
    routes.register(b, id, now, second, 2).unwrap();
    routes.register(b, b"example0", now, second, 3).unwrap();
    assert_eq!(routes.next_deadline(), Some(second));
    assert!(matches!(
        routes.register(a, id, now, first, 9),
        Err(RegisterInitialRouteError::Duplicate)
    ));
    assert_eq!(routes.next_deadline(), Some(second));
    routes.register(a, b"earliest", now, first, 4).unwrap();
    assert_eq!(routes.next_deadline(), Some(first));
    assert_eq!(routes.evict_expired(now), 0);
    assert_eq!(
        routes.take_pending(a, b"earliest", now, |owner| *owner == 9),
        Err(TakeInitialRouteError::StaleOwner)
    );
    assert_eq!(routes.next_deadline(), Some(first));
    assert_eq!(routes.take_pending(a, b"earliest", now, |_| true), Ok(4));
    assert_eq!(routes.next_deadline(), Some(second));
    assert!(routes.retire(b, id, &2));
    assert_eq!(routes.next_deadline(), Some(second));
    assert_eq!(routes.evict_expired(first), 0);
    assert_eq!(routes.evict_expired(second), 1);
    assert_eq!(routes.next_deadline(), Some(last));
    assert_eq!(routes.evict_expired(last), 1);
    assert_eq!(routes.next_deadline(), None);
}

#[test]
fn ready_initial_expiry_does_not_poll_or_consume_the_receive() {
    use async_lattice::runtime::timer::Clock;
    use quic_lattice_platform::routing::{InitialPath, InitialWait, OriginalInitialRoutes};
    use std::{
        pin::pin,
        task::{Context, Poll, Waker},
        time::Instant,
    };

    struct Fixed(Instant);
    impl Clock for Fixed {
        fn now(&self) -> Instant {
            self.0
        }
        async fn sleep_until(&self, _: Instant) {
            panic!("no timer is needed for an overdue route");
        }
    }

    let first = Instant::now();
    let deadline = first + std::time::Duration::from_secs(1);
    let path = InitialPath {
        local: "[::1]:853".parse().unwrap(),
        peer: "[::1]:10000".parse().unwrap(),
    };
    let mut routes = OriginalInitialRoutes::new(1, 1);
    routes
        .register(path, b"original", first, deadline, ())
        .unwrap();
    let now = Fixed(deadline);
    let mut receive = pin!(std::future::ready(42));
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        pin!(routes.wait_for_receive(&now, receive.as_mut())).poll(&mut cx),
        Poll::Ready(InitialWait::Expired(1))
    );
    assert_eq!(
        pin!(routes.wait_for_receive(&now, receive.as_mut())).poll(&mut cx),
        Poll::Ready(InitialWait::Received(42))
    );
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[test]
fn keep_the_same_native_udp_read_across_an_initial_expiry() {
    use async_lattice::{native::Runtime, runtime::timer::Clock};
    use quic_lattice_platform::routing::{InitialPath, InitialWait, OriginalInitialRoutes};
    use std::{future::poll_fn, pin::pin, task::Poll, time::Duration};
    use transport_lattice::{
        NativeProvider,
        platform::{UdpBind, UdpSocket},
    };

    let mut runtime = Runtime::new().unwrap();
    let clock = runtime.handle().clone();
    let provider = NativeProvider::new(clock.reactor().clone());
    runtime
        .block_on_until(clock.now() + Duration::from_secs(5), async {
            let local = "127.0.0.1:0".parse().unwrap();
            let receiver = UdpBind::bind(&provider, local).await.unwrap();
            let sender = UdpBind::bind(&provider, local).await.unwrap();
            let path = InitialPath {
                local: receiver.local_addr().unwrap(),
                peer: sender.local_addr().unwrap(),
            };
            let mut routes = OriginalInitialRoutes::new(1, 1);
            let mut packet = [0; 32];
            {
                let mut receive = pin!(receiver.recv_from(&mut packet));
                poll_fn(|cx| {
                    assert!(
                        receive.as_mut().poll(cx).is_pending(),
                        "UDP read has started with no data"
                    );
                    Poll::Ready(())
                })
                .await;
                let now = clock.now();
                routes
                    .register(path, b"original", now, now + Duration::from_millis(20), ())
                    .unwrap();
                assert!(matches!(
                    routes.wait_for_receive(&clock, receive.as_mut()).await,
                    InitialWait::Expired(1)
                ));
                // The same receive is kept pinned, including any backend request it owns.
                sender.send_to(b"next datagram", path.local).await.unwrap();
                let InitialWait::Received(result) =
                    routes.wait_for_receive(&clock, receive.as_mut()).await
                else {
                    panic!("expected the parked UDP read to finish");
                };
                let meta = result.unwrap();
                assert_eq!(meta.peer, path.peer);
                assert_eq!(meta.len, b"next datagram".len());
                assert!(!meta.truncated);
            }
            assert_eq!(&packet[..b"next datagram".len()], b"next datagram");
        })
        .unwrap();
}

#[test]
fn keep_a_datagram_completed_during_the_deadline_poll() {
    use async_lattice::runtime::timer::Clock;
    use quic_lattice_platform::routing::{InitialPath, InitialWait, OriginalInitialRoutes};
    use std::{
        future::poll_fn,
        pin::pin,
        sync::Mutex,
        task::{Context, Poll, Waker},
        time::{Duration, Instant},
    };

    struct Manual(Mutex<Instant>);
    impl Clock for Manual {
        fn now(&self) -> Instant {
            *self.0.lock().unwrap()
        }
        async fn sleep_until(&self, deadline: Instant) {
            poll_fn(|_| {
                if self.now() >= deadline {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await
        }
    }

    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let path = InitialPath {
        local: "[::1]:853".parse().unwrap(),
        peer: "[::1]:10001".parse().unwrap(),
    };
    let clock = Manual(Mutex::new(now));
    let mut routes = OriginalInitialRoutes::new(1, 1);
    routes
        .register(path, b"original", now, deadline, ())
        .unwrap();
    let mut receive = pin!(async {
        *clock.0.lock().unwrap() = deadline;
        [42, 43]
    });
    let mut cx = Context::from_waker(Waker::noop());
    assert_eq!(
        pin!(routes.wait_for_receive(&clock, receive.as_mut())).poll(&mut cx),
        Poll::Ready(InitialWait::Received([42, 43]))
    );
    let mut next = pin!(std::future::pending::<()>());
    assert_eq!(
        pin!(routes.wait_for_receive(&clock, next.as_mut())).poll(&mut cx),
        Poll::Ready(InitialWait::Expired(1))
    );
}

#[test]
fn issued_cid_handoff_is_atomic_and_keeps_the_original_route_on_refusal() {
    use quic_lattice_model::{LocalConnectionIdError as Cid, LocalConnectionIds};
    use quic_lattice_platform::routing::{
        InitialPath, OriginalInitialRoute as Alias, OriginalInitialRoutes,
        PromoteInitialRouteError as Error, TakeInitialRouteError as Take, route_existing_v1,
    };
    use std::time::{Duration, Instant};

    let path = InitialPath {
        local: "[::1]:853".parse().unwrap(),
        peer: "[::1]:10000".parse().unwrap(),
    };
    let other_path = InitialPath {
        peer: "[::1]:10001".parse().unwrap(),
        ..path
    };
    let now = Instant::now();
    let deadline = now + Duration::from_secs(3);
    let next = deadline + Duration::from_secs(1);
    let original = b"original";
    let cid = *b"local-id";
    let old = *b"other-id";
    let mut pending = OriginalInitialRoutes::new(2, 1);
    let mut issued = LocalConnectionIds::<_, 8>::new(1).unwrap();
    let unique = Box::new(17_u32);
    let address = (&*unique) as *const u32;
    pending
        .register(path, original, now, deadline, unique)
        .unwrap();
    pending
        .register(other_path, original, now, next, Box::new(99))
        .unwrap();
    issued.register(old, Box::new(8)).unwrap();

    assert_eq!(
        pending.promote_to_issued(path, original, now, &mut issued, old, |_| panic!(
            "duplicate"
        )),
        Err(Error::Issued(Cid::Duplicate))
    );
    assert_eq!(
        pending.promote_to_issued(path, original, now, &mut issued, cid, |_| panic!("full")),
        Err(Error::Issued(Cid::Capacity))
    );
    assert_eq!(pending.next_deadline(), Some(deadline));
    assert_eq!(issued.lookup(&old).map(|p| **p), Some(8));
    assert_eq!(issued.take_if(&old, |p| **p == 8).map(|p| *p), Some(8));

    assert_eq!(
        pending.promote_to_issued(path, original, now, &mut issued, cid, |_| false),
        Err(Error::Original(Take::StaleOwner))
    );
    assert_eq!(
        pending.promote_to_issued(path, original, deadline, &mut issued, cid, |_| panic!(
            "expired"
        )),
        Err(Error::Original(Take::Expired))
    );
    assert_eq!(
        pending.promote_to_issued(path, b"wrong-id", now, &mut issued, cid, |_| panic!(
            "missing"
        )),
        Err(Error::Original(Take::Missing))
    );
    assert!(issued.lookup(&cid).is_none());
    assert_eq!(pending.next_deadline(), Some(deadline));
    let Alias::Pending(retained) = pending.lookup(path, original, now) else {
        panic!("refusal moved the original owner");
    };
    assert_eq!((&**retained) as *const u32, address);

    pending
        .promote_to_issued(path, original, now, &mut issued, cid, |p| **p == 17)
        .unwrap();
    assert_eq!(pending.lookup(path, original, now), Alias::Missing);
    assert_eq!(
        pending.lookup(other_path, original, now),
        Alias::Pending(&Box::new(99))
    );
    assert_eq!(pending.next_deadline(), Some(next));
    let (wire, length) = datagram(V1PacketKind::Handshake, &cid, &[], 20);
    let found = route_existing_v1(&issued, &wire[..length], false)
        .unwrap()
        .unwrap();
    assert_eq!((&**found) as *const u32, address);
    assert!(issued.take_if(&cid, |p| **p == 8).is_none());
    assert_eq!(issued.take_if(&cid, |p| **p == 17).map(|p| *p), Some(17));
    assert!(issued.lookup(&cid).is_none());
}

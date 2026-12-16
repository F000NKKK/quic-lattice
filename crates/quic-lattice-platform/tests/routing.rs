use quic_lattice_model::{LocalConnectionIdError, LocalConnectionIds};
use quic_lattice_platform::routing::route_existing_v1;
use quic_lattice_wire::HeaderError;

#[test]
fn routes_long_and_short_headers_to_existing_connections_only() {
    let mut routes = LocalConnectionIds::<_, 4>::new(3).unwrap();
    routes.register(*b"abcd", 10).unwrap();
    routes.register(*b"next", 10).unwrap();
    routes.register(*b"wxyz", 20).unwrap();
    assert_eq!(
        route_existing_v1(&routes, b"\xc0\x00\x00\x00\x01\x04abcd\x00\x22", false),
        Ok(Some(&10))
    );
    assert_eq!(
        route_existing_v1(&routes, b"\x40next\xaa", false),
        Ok(Some(&10))
    );
    assert_eq!(
        route_existing_v1(&routes, b"\x40wxyz\xaa", false),
        Ok(Some(&20))
    );
    assert_eq!(route_existing_v1(&routes, b"\x40none\xaa", false), Ok(None));
    assert_eq!(
        routes.register(*b"more", 30),
        Err(LocalConnectionIdError::Capacity)
    );
    assert_eq!(
        routes.register(*b"next", 20),
        Err(LocalConnectionIdError::Duplicate)
    );
    assert_eq!(
        route_existing_v1(&routes, b"\x40next\xaa", false),
        Ok(Some(&10))
    );

    assert!(!routes.retire(b"abcd", &20));
    assert!(routes.retire(b"abcd", &10));
    assert_eq!(route_existing_v1(&routes, b"\x40abcd\xaa", false), Ok(None));
    assert_eq!(
        route_existing_v1(&routes, b"\x40next\xaa", false),
        Ok(Some(&10))
    );
    routes.register(*b"more", 30).unwrap();
}

#[test]
fn rejects_truncated_datagrams_and_does_not_route_version_negotiation() {
    let mut routes = LocalConnectionIds::<_, 4>::new(1).unwrap();
    routes.register(*b"abcd", 10).unwrap();
    assert_eq!(
        route_existing_v1(&routes, b"\x40abcd\xaa", true),
        Err(HeaderError::Truncated)
    );
    assert_eq!(
        route_existing_v1(&routes, b"\x40abc", false),
        Err(HeaderError::Truncated)
    );
    assert_eq!(
        route_existing_v1(&routes, b"", false),
        Err(HeaderError::Truncated)
    );
    assert_eq!(
        route_existing_v1(&routes, b"\xc0\x00\x00\x00\x00\x04abcd\x00", false),
        Err(HeaderError::NotVersion1)
    );
    assert_eq!(
        route_existing_v1(&routes, b"\xc0\x00\x00\x00\x01\x03abc\x00", false),
        Ok(None)
    );
    assert!(matches!(
        LocalConnectionIds::<u8, 0>::new(1),
        Err(LocalConnectionIdError::Length)
    ));
}

#[test]
fn owned_short_routing_releases_unselected_owners_without_touching_keys() {
    use std::{alloc::Layout, io};

    use async_lattice::io::OwnedBuffer;
    use mem_materia::native::SlabPool;
    use quic_lattice_model::PacketNumber;
    use quic_lattice_platform::{
        packet::LongPacketProtection,
        routing::{RoutedShortError, ShortReceiveContext, receive_routed_v1_short_owned},
    };

    struct NeverOpen;
    impl LongPacketProtection for NeverOpen {
        type Error = io::Error;

        fn sample_len(&self) -> usize {
            panic!("unselected packet must not touch the crypto provider")
        }

        fn unprotect_header(
            &self,
            _: &[u8],
            _: &mut u8,
            _: &mut [u8; 4],
        ) -> Result<(), Self::Error> {
            unreachable!()
        }

        fn open_payload<'b>(
            &self,
            _: PacketNumber,
            _: &[u8],
            _: &'b mut [u8],
        ) -> Result<&'b [u8], Self::Error> {
            unreachable!()
        }
    }

    let pool = SlabPool::new(Layout::from_size_align(64, 64).unwrap(), 1).unwrap();
    let mut routes = LocalConnectionIds::<_, 4>::new(1).unwrap();
    routes.register(*b"abcd", 10).unwrap();
    let mut selected = 0;
    for (bytes, truncated, should_select) in [
        (b"\x40abcd\xaa".as_slice(), true, false),
        (b"\x40abc", false, false),
        (b"\x40none\xaa", false, false),
        (b"\x40abcd\xaa", false, true),
    ] {
        let mut lease = pool.try_acquire().unwrap();
        let base = lease.as_ref().as_ptr();
        lease.as_mut()[..bytes.len()].copy_from_slice(bytes);
        let mut datagram = OwnedBuffer::new(lease);
        datagram.retain(0..bytes.len()).unwrap();
        let result = receive_routed_v1_short_owned(
            &routes,
            datagram,
            truncated,
            |route| -> Option<ShortReceiveContext<'_, NeverOpen, 4>> {
                assert!(should_select);
                assert_eq!(*route, 10);
                selected += 1;
                None
            },
        );
        if truncated || bytes.len() < 5 {
            assert!(matches!(
                result,
                Err(RoutedShortError::Header(HeaderError::Truncated))
            ));
        } else {
            assert!(matches!(result, Ok(None)));
        }
        let reclaimed = pool.try_acquire().unwrap();
        assert_eq!(reclaimed.as_ref().as_ptr(), base);
    }
    assert_eq!(selected, 1);
}

#[test]
fn routed_long_refuses_truncation_and_unknown_connections_without_mutation() {
    use quic_lattice_platform::routing::route_existing_v1_long;
    use quic_lattice_wire::V1PacketError;
    // Initial, v1, four-byte destination, no source or token, one protected byte.
    let known = *b"\xc0\0\0\0\x01\x04abcd\0\0\x01\xaa";
    let mut bytes = known;
    let mut routes = LocalConnectionIds::new(1).unwrap();
    routes.register(*b"abcd", 10).unwrap();
    assert!(matches!(
        route_existing_v1_long(&routes, &mut bytes, true),
        Err(V1PacketError::Header(HeaderError::Truncated))
    ));
    assert_eq!(bytes, known);
    bytes[6..10].copy_from_slice(b"none");
    let unknown = bytes;
    assert!(
        route_existing_v1_long(&routes, &mut bytes, false)
            .unwrap()
            .is_none()
    );
    assert_eq!(bytes, unknown);
    let routed = route_existing_v1_long(&routes, &mut bytes[..0], false);
    assert!(matches!(
        routed,
        Err(V1PacketError::Header(HeaderError::Truncated))
    ));
}

#[test]
fn routed_suffix_is_discarded_after_an_undelimitable_long_packet() {
    use quic_lattice_platform::routing::{RoutedLongTailStep, route_existing_v1_long};
    use quic_lattice_wire::V1PacketError;
    // A structurally bounded Initial, followed by an incomplete long prefix.
    let mut bytes = *b"\xc0\0\0\0\x01\x04abcd\0\0\x01\xaa\xc0\0";
    let mut routes = LocalConnectionIds::new(1).unwrap();
    routes.register(*b"abcd", 10).unwrap();
    let routed = route_existing_v1_long(&routes, &mut bytes, false)
        .unwrap()
        .unwrap();
    let (_, mut tail) = routed.into_packets();
    assert!(!tail.is_empty());
    assert!(matches!(
        tail.next_long(),
        Err(V1PacketError::Header(HeaderError::Truncated))
    ));
    assert!(
        tail.is_empty(),
        "a structural failure leaves no trusted later boundary"
    );
    assert!(matches!(
        tail.next_long().unwrap(),
        RoutedLongTailStep::NoLongPacket
    ));
}

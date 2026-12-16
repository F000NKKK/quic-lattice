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

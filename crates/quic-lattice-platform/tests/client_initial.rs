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

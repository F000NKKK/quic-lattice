use quic_lattice_model::VarInt;
use quic_lattice_wire::{ConnectionIdFrame, FrameError, FrameRef, NewConnectionId};

fn n(value: u64) -> VarInt {
    VarInt::new(value).unwrap()
}

#[test]
fn borrows_advertised_id_and_token_and_leaves_the_following_frame() {
    let token = [0x5a; 16];
    for id in [&b"x"[..], &[0x5b; 20][..]] {
        let expected = NewConnectionId::new(n(64), n(2), id, &token).unwrap();
        let frame = ConnectionIdFrame::New(expected);
        let mut bytes = [0x99; 64];
        let tail = frame.encode(&mut bytes).unwrap();
        assert!(tail.iter().all(|&b| b == 0x99));
        tail[0] = 1;
        let (FrameRef::ConnectionId(ConnectionIdFrame::New(parsed)), tail) =
            FrameRef::parse(&bytes[..frame.encoded_len() + 1]).unwrap()
        else {
            panic!("expected ID");
        };
        assert_eq!(parsed, expected);
        let pos = 1 + n(64).minimum_width().bytes() + 1 + 1;
        assert!(std::ptr::eq(
            parsed.connection_id().as_ptr(),
            bytes[pos..].as_ptr()
        ));
        assert!(std::ptr::eq(
            parsed.reset_token().as_ptr(),
            bytes[pos + id.len()..].as_ptr()
        ));
        assert_eq!(FrameRef::parse(tail).unwrap().0, FrameRef::Ping);
        for end in 0..frame.encoded_len() {
            assert_eq!(FrameRef::parse(&bytes[..end]), Err(FrameError::Truncated));
        }
    }
}

#[test]
fn refuses_invalid_id_length_and_retirement_order_without_mutating_short_output() {
    let token = [0; 16];
    for len in [0, 21] {
        assert_eq!(
            NewConnectionId::new(n(2), n(0), &[0; 21][..len], &token),
            Err(FrameError::ConnectionIdLength)
        );
        assert_eq!(
            FrameRef::parse(&[0x18, 2, 0, len as u8]),
            Err(FrameError::ConnectionIdLength)
        );
    }
    assert_eq!(
        NewConnectionId::new(n(2), n(3), b"id", &token),
        Err(FrameError::ConnectionIdRetirementOrder)
    );
    let mut invalid_order = [0; 21];
    invalid_order[..5].copy_from_slice(b"\x18\x02\x03\x01x");
    assert_eq!(
        FrameRef::parse(&invalid_order),
        Err(FrameError::ConnectionIdRetirementOrder)
    );
    let frame = ConnectionIdFrame::New(NewConnectionId::new(n(1), n(0), b"x", &token).unwrap());
    let mut short = [0x72; 20];
    assert!(frame.encode(&mut short).is_err());
    assert_eq!(short, [0x72; 20]);
}

#[test]
fn retirement_uses_the_canonical_type_and_accepts_a_wider_sequence_field() {
    let frame = ConnectionIdFrame::Retire(n(3));
    let mut output = [0xff; 4];
    assert_eq!(frame.encode(&mut output).unwrap(), [0xff, 0xff]);
    assert_eq!(&output[..2], &[0x19, 3]);
    assert_eq!(
        FrameRef::parse(&[0x19, 0x40, 0x03, 1]),
        Ok((FrameRef::ConnectionId(frame), &[1][..]))
    );
    assert_eq!(
        FrameRef::parse(&[0x40, 0x19, 3]),
        Err(FrameError::NonMinimalType)
    );
    assert_eq!(FrameRef::parse(&[0x19]), Err(FrameError::Truncated));
}

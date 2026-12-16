use quic_lattice_wire::{FrameError, FrameRef, PathProbe};

#[test]
fn parses_borrowed_probe_and_preserves_the_next_frame() {
    let token = b"12345678";
    for (kind, expected) in [
        (0x1a, PathProbe::Challenge(token)),
        (0x1b, PathProbe::Response(token)),
    ] {
        let mut bytes = [0; 11];
        bytes[0] = kind;
        bytes[1..9].copy_from_slice(token);
        bytes[9] = 1;
        let (FrameRef::PathProbe(probe), after) = FrameRef::parse(&bytes).unwrap() else {
            panic!("expected path probe");
        };
        assert_eq!(probe, expected);
        assert!(std::ptr::eq(probe.data().as_ptr(), bytes[1..].as_ptr()));
        assert!(std::ptr::eq(after.as_ptr(), bytes[9..].as_ptr()));
        assert_eq!(FrameRef::parse(after).unwrap().0, FrameRef::Ping);
        for len in 0..9 {
            assert_eq!(FrameRef::parse(&bytes[..len]), Err(FrameError::Truncated));
        }
    }
}

#[test]
fn prepares_only_the_nine_output_bytes_and_leaves_short_buffers_untouched() {
    let token = b"abcdef12";
    for (kind, probe) in [
        (0x1a, PathProbe::Challenge(token)),
        (0x1b, PathProbe::Response(token)),
    ] {
        let mut output = [0x55; 11];
        let tail = probe.encode(&mut output).unwrap();
        assert_eq!(tail, &[0x55; 2]);
        assert_eq!(output[0], kind);
        assert_eq!(&output[1..9], token);
        let mut short = [0x99; 8];
        assert!(probe.encode(&mut short).is_err());
        assert_eq!(short, [0x99; 8]);
    }
    assert_eq!(
        FrameRef::parse(b"\x40\x1aabcdefgh"),
        Err(FrameError::NonMinimalType)
    );
}

use quic_lattice_model::{PeerConnectionIdError, PeerConnectionIds, VarInt};

fn n(value: u64) -> VarInt {
    VarInt::new(value).unwrap()
}

#[test]
fn assigned_ids_never_move_to_another_path() {
    let mut ids = PeerConnectionIds::<_, 2>::new(1, b"start", None).unwrap();
    assert_eq!(ids.bind(1).unwrap().connection_id(), b"start");
    assert!(ids.bind(2).is_none());
    assert_eq!(
        ids.receive(n(1), n(0), b"next", &[0x92; 16], &mut []),
        Ok(0)
    );
    let second = ids.bind(2).unwrap();
    assert_eq!(
        (second.sequence(), second.connection_id()),
        (n(1), &b"next"[..])
    );
    assert_eq!(ids.bind(2).unwrap().reset_token(), Some(&[0x92; 16]));
    assert!(ids.bind(3).is_none());
    assert_eq!(ids.bind(1).unwrap().sequence(), n(0));
}

#[test]
fn retiring_before_admission_is_atomic_and_reordered_advertisements_do_not_reappear() {
    let mut ids = PeerConnectionIds::<_, 2>::new(1, b"initial", None).unwrap();
    assert_eq!(ids.receive(n(1), n(0), b"spare", &[1; 16], &mut []), Ok(0));
    assert_eq!(
        ids.receive(n(2), n(0), b"replace", &[2; 16], &mut []),
        Err(PeerConnectionIdError::Limit)
    );
    assert_eq!(
        ids.receive(n(2), n(1), b"replace", &[2; 16], &mut []),
        Err(PeerConnectionIdError::RetireOutput)
    );
    assert_eq!(ids.bind(1).unwrap().connection_id(), b"initial");

    let mut retired = [n(99); 3];
    assert_eq!(
        ids.receive(n(2), n(1), b"replace", &[2; 16], &mut retired),
        Ok(1)
    );
    assert_eq!(retired, [n(0), n(99), n(99)]);
    assert_eq!(ids.bind(1).unwrap().connection_id(), b"spare");
    assert_eq!(
        ids.receive(n(0), n(0), b"initial", &[3; 16], &mut retired),
        Ok(1)
    );
    assert_eq!(retired[0], n(0));
    assert_eq!(ids.bind(2).unwrap().connection_id(), b"replace");
    assert!(ids.bind(3).is_none());
}

#[test]
fn conflicting_live_sequences_ids_and_reset_tokens_never_change_bindings() {
    let mut ids = PeerConnectionIds::<_, 3>::new(1, b"initial", Some(&[0; 16])).unwrap();
    assert_eq!(ids.receive(n(1), n(0), b"next", &[1; 16], &mut []), Ok(0));
    assert_eq!(ids.receive(n(1), n(0), b"next", &[1; 16], &mut []), Ok(0));
    for (sequence, id, token) in [
        (1, &b"different"[..], [1; 16]),
        (1, &b"next"[..], [2; 16]),
        (2, &b"next"[..], [2; 16]),
        (2, &b"unique"[..], [0; 16]),
    ] {
        assert_eq!(
            ids.receive(n(sequence), n(0), id, &token, &mut []),
            Err(PeerConnectionIdError::Conflict)
        );
    }
    assert_eq!(ids.bind(1).unwrap().connection_id(), b"initial");
    assert_eq!(ids.bind(2).unwrap().connection_id(), b"next");
    assert!(ids.bind(3).is_none());
}

use quic_lattice_model::PathAmplification;

#[test]
fn admits_only_three_times_the_attributed_payload_before_validation() {
    let mut path = PathAmplification::unvalidated();
    assert!(path.reserve(1).is_none());
    path.receive_attributed(1_200);
    assert_eq!(path.remaining(), Some(3_600));
    assert!(path.reserve(3_601).is_none());
    path.reserve(1_201).unwrap().commit();
    assert_eq!(path.remaining(), Some(2_399));
    path.reserve(2_399).unwrap().commit();
    assert_eq!(path.remaining(), Some(0));
    path.receive_attributed(120);
    path.reserve(360).unwrap().commit();
    assert!(path.reserve(1).is_none());
}

#[test]
fn an_abandoned_reservation_spends_nothing_and_paths_never_share_credit() {
    let mut original = PathAmplification::unvalidated();
    let mut candidate = PathAmplification::unvalidated();
    original.receive_attributed(1_200);
    candidate.receive_attributed(40);
    {
        let _cancelled = original.reserve(3_600).unwrap();
    }
    assert_eq!(original.remaining(), Some(3_600));
    assert_eq!(candidate.remaining(), Some(120));
    assert!(candidate.reserve(121).is_none());

    original.validate_address();
    original.validate_address();
    original.reserve(u64::MAX).unwrap().commit();
    original.receive_attributed(1_200);
    assert_eq!(original.remaining(), None);
    assert_eq!(candidate.remaining(), Some(120));
}

#[test]
fn arithmetic_saturates_without_wraparound_or_minting_new_credit() {
    let mut path = PathAmplification::unvalidated();
    path.receive_attributed(u64::MAX);
    path.receive_attributed(u64::MAX);
    assert_eq!(path.remaining(), Some(u64::MAX));
    path.reserve(u64::MAX - 1).unwrap().commit();
    path.receive_attributed(0);
    assert_eq!(path.remaining(), Some(1));
    assert!(path.reserve(2).is_none());
    path.reserve(1).unwrap().commit();
    assert!(path.reserve(1).is_none());
}

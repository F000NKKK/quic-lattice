use quic_lattice_model::{PathProof, PathSelection, PathSwitch};

#[test]
fn the_active_route_survives_candidate_probing_until_full_proof() {
    let mut paths = PathSelection::new(1);
    assert!(!paths.stage(1));
    assert!(paths.stage(2));
    assert!(!paths.stage(3));
    assert_eq!(paths.active(), 1);
    assert!(!paths.receive_candidate_datagram(3, 1000));
    assert!(paths.reserve_candidate_probe(2, 1).is_none());
    assert!(paths.receive_candidate_datagram(2, 100));
    assert!(paths.reserve_candidate_probe(2, 301).is_none());
    paths.reserve_candidate_probe(2, 300).unwrap().commit();
    assert!(paths.reserve_candidate_probe(2, 1).is_none());

    assert_eq!(
        paths.apply_proof(PathProof {
            path: 3,
            minimum_mtu: true
        }),
        None
    );
    assert_eq!(
        paths.apply_proof(PathProof {
            path: 2,
            minimum_mtu: false
        }),
        None
    );
    assert_eq!(paths.active(), 1);
    {
        let _full_probe = paths.reserve_candidate_probe(2, 1200).unwrap();
    }
    assert_eq!(
        paths.apply_proof(PathProof {
            path: 2,
            minimum_mtu: true
        }),
        Some(PathSwitch {
            previous: 1,
            active: 2
        })
    );
    assert_eq!(paths.active(), 2);
    assert!(paths.reserve_candidate_probe(2, 1).is_none());
    assert_eq!(
        paths.apply_proof(PathProof {
            path: 2,
            minimum_mtu: true
        }),
        None
    );
}

#[test]
fn abandoning_a_candidate_never_moves_the_active_route_or_reuses_credit() {
    let mut paths = PathSelection::new(1);
    assert!(paths.stage(2));
    assert!(!paths.abandon(3));
    assert!(paths.receive_candidate_datagram(2, 1200));
    assert!(paths.abandon(2));
    assert!(!paths.abandon(2));
    assert!(paths.stage(3));
    assert!(paths.reserve_candidate_probe(3, 1).is_none());
    assert_eq!(
        paths.apply_proof(PathProof {
            path: 2,
            minimum_mtu: true
        }),
        None
    );
    assert_eq!(paths.active(), 1);
}

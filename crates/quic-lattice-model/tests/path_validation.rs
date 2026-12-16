use std::time::Duration;

use quic_lattice_model::{PathChallengeError, PathChallenges, PathProof};

const A: &[u8; 8] = b"probe123";
const B: &[u8; 8] = b"probe456";
const C: &[u8; 8] = b"probe789";

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

#[test]
fn response_returns_the_original_path_and_distinguishes_minimum_mtu() {
    let mut pending = PathChallenges::<_, 2>::new();
    pending
        .reserve(3, *A, 1199, ms(1), ms(100))
        .unwrap()
        .commit();
    pending
        .reserve(8, *B, 1200, ms(1), ms(110))
        .unwrap()
        .commit();
    assert_eq!(pending.accept_authenticated_response(C, ms(2)), None);
    assert_eq!(
        pending.accept_authenticated_response(B, ms(3)),
        Some(PathProof {
            path: 8,
            minimum_mtu: true
        })
    );
    assert_eq!(pending.accept_authenticated_response(B, ms(4)), None);
    assert_eq!(
        pending.accept_authenticated_response(A, ms(5)),
        Some(PathProof {
            path: 3,
            minimum_mtu: false
        })
    );
    assert_eq!(pending.accept_authenticated_response(A, ms(6)), None);
}

#[test]
fn capacity_deadlines_and_abandonment_do_not_steal_another_paths_probe() {
    let mut pending = PathChallenges::<_, 2>::new();
    pending
        .reserve(3, *A, 1200, ms(0), ms(10))
        .unwrap()
        .commit();
    assert_eq!(
        pending.reserve(8, *A, 1200, ms(1), ms(50)).err(),
        Some(PathChallengeError::Duplicate)
    );
    pending
        .reserve(8, *B, 1200, ms(1), ms(30))
        .unwrap()
        .commit();
    assert_eq!(
        pending.reserve(8, *C, 1200, ms(2), ms(50)).err(),
        Some(PathChallengeError::Capacity)
    );
    assert_eq!(pending.accept_authenticated_response(A, ms(10)), None);
    pending
        .reserve(3, *C, 1200, ms(10), ms(40))
        .unwrap()
        .commit();
    pending.abandon_path(3);
    assert_eq!(pending.accept_authenticated_response(C, ms(11)), None);
    assert_eq!(
        pending
            .accept_authenticated_response(B, ms(12))
            .unwrap()
            .path,
        8
    );
}

#[test]
fn unsent_and_already_expired_challenges_never_validate() {
    let mut pending = PathChallenges::<_, 1>::new();
    assert_eq!(
        pending.reserve(3, *A, 1, ms(10), ms(10)).err(),
        Some(PathChallengeError::Expired)
    );
    {
        let _unsent = pending.reserve(3, *A, 1200, ms(10), ms(20)).unwrap();
    }
    assert_eq!(pending.accept_authenticated_response(A, ms(11)), None);
    pending
        .reserve(3, *B, 1200, ms(11), ms(21))
        .unwrap()
        .commit();
    pending
        .reserve(7, *C, 1200, ms(21), ms(40))
        .unwrap()
        .commit();
    assert_eq!(pending.accept_authenticated_response(B, ms(22)), None);
    assert_eq!(
        pending
            .accept_authenticated_response(C, ms(22))
            .unwrap()
            .path,
        7
    );
}

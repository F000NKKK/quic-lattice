use core::time::Duration;
use quic_lattice_model::{ConnectionIdle, ConnectionTermination};

fn ms(value: u64) -> Duration {
    Duration::from_millis(value)
}

#[test]
fn negotiated_idle_limit_uses_the_smaller_nonzero_offer_and_the_pto_floor() {
    let idle = ConnectionIdle::new(ms(100));
    assert_eq!(idle.deadline(ms(0), ms(0), ms(90)), None);
    assert_eq!(idle.deadline(ms(1000), ms(800), ms(20)), Some(ms(900)));
    assert_eq!(idle.deadline(ms(700), ms(800), ms(20)), Some(ms(800)));
    assert_eq!(idle.deadline(ms(250), ms(0), ms(120)), Some(ms(460)));
    assert_eq!(idle.deadline(ms(0), ms(250), ms(30)), Some(ms(350)));
    assert_eq!(
        idle.deadline(Duration::MAX, ms(0), ms(1)),
        Some(Duration::MAX)
    );
    assert_eq!(
        idle.deadline(ms(2), ms(3), Duration::MAX),
        Some(Duration::MAX)
    );
}

#[test]
fn acknowledgments_and_repeated_sends_do_not_keep_an_unresponsive_connection_alive() {
    let mut idle = ConnectionIdle::new(ms(0));
    let deadline = |value: &ConnectionIdle| value.deadline(ms(200), ms(500), ms(10));
    assert_eq!(deadline(&idle), Some(ms(200)));

    idle.packet_sent(ms(20), false);
    assert_eq!(deadline(&idle), Some(ms(200)));
    idle.packet_sent(ms(30), true);
    assert_eq!(deadline(&idle), Some(ms(230)));
    idle.packet_sent(ms(175), true);
    idle.packet_sent(ms(190), false);
    assert_eq!(deadline(&idle), Some(ms(230)));

    idle.peer_packet_processed(ms(200));
    assert_eq!(deadline(&idle), Some(ms(400)));
    idle.packet_sent(ms(225), false);
    assert_eq!(deadline(&idle), Some(ms(400)));
    idle.packet_sent(ms(240), true);
    idle.packet_sent(ms(375), true);
    assert_eq!(deadline(&idle), Some(ms(440)));
}

#[test]
fn stale_idle_wake_does_not_close_a_refreshed_connection_or_shorten_draining() {
    let mut idle = ConnectionIdle::new(ms(0));
    let mut connection = ConnectionTermination::Open;
    let deadline = |value: &ConnectionIdle| value.deadline(ms(500), ms(250), ms(20));
    assert!(!connection.expire_idle(ms(0), None));
    assert_eq!(deadline(&idle), Some(ms(250)));

    idle.peer_packet_processed(ms(125));
    assert!(!connection.expire_idle(ms(250), deadline(&idle)));
    assert!(connection.allows_application());
    assert!(connection.expire_idle(ms(375), deadline(&idle)));
    assert_eq!(connection, ConnectionTermination::Closed);
    assert!(!connection.expire_idle(ms(500), deadline(&idle)));
    connection.peer_close_received(ms(500), ms(20));
    assert_eq!(connection, ConnectionTermination::Closed);

    let mut draining = ConnectionTermination::Open;
    draining.peer_close_received(ms(370), ms(20));
    assert!(!draining.expire_idle(ms(375), deadline(&idle)));
    assert_eq!(draining.deadline(), Some(ms(430)));
    draining.advance(ms(430));
    assert_eq!(draining, ConnectionTermination::Closed);
}

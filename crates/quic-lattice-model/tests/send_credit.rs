use quic_lattice_model::{ConnectionSend, ConnectionSendError as Error, StreamId, VarInt};

fn v(value: u64) -> VarInt {
    VarInt::new(value).unwrap()
}

fn id(value: u64) -> StreamId {
    StreamId::from_varint(v(value))
}

#[test]
fn reserves_only_new_high_watermark_and_never_charges_a_dropped_send() {
    let (a, b) = (id(0), id(4));
    let mut send = ConnectionSend::new(v(8), 2);
    send.register(a, v(12)).unwrap();
    send.register(b, v(3)).unwrap();
    assert_eq!(send.reserve(a, v(4), 2).unwrap().commit(), 6);
    assert_eq!(send.reserve(a, v(0), 5).unwrap().commit(), 0);
    assert_eq!(send.reserve(a, v(4), 3).unwrap().commit(), 1);
    assert!(matches!(send.reserve(b, v(0), 4), Err(Error::StreamCredit)));
    assert!(matches!(
        send.reserve(b, v(0), 2),
        Err(Error::ConnectionCredit)
    ));
    assert_eq!(send.used(), v(7));
    assert_eq!(send.highest(b), Some(v(0)));
    {
        let _never_sent = send.reserve(b, v(0), 1).unwrap();
    }
    assert_eq!(send.used(), v(7));
    assert_eq!(send.highest(b), Some(v(0)));
    assert_eq!(send.reserve(b, v(0), 1).unwrap().commit(), 1);
    assert_eq!(send.used(), v(8));
}

#[test]
fn reordered_updates_never_reduce_credit_and_limits_do_not_wrap() {
    let (a, b, unknown) = (id(0), id(4), id(8));
    let mut send = ConnectionSend::new(v(0), 2);
    send.register(a, v(1)).unwrap();
    send.register(b, v(5)).unwrap();
    assert_eq!(send.register(unknown, v(0)), Err(Error::Capacity));
    assert_eq!(send.register(a, v(0)), Err(Error::DuplicateStream));
    assert_eq!(
        send.increase_stream_limit(unknown, v(5)),
        Err(Error::UnknownStream)
    );
    assert!(matches!(
        send.reserve(a, v(0), 1),
        Err(Error::ConnectionCredit)
    ));
    send.increase_limit(v(VarInt::MAX));
    send.increase_limit(v(0));
    send.increase_stream_limit(a, v(VarInt::MAX)).unwrap();
    send.increase_stream_limit(a, v(0)).unwrap();
    assert!(matches!(
        send.reserve(a, v(VarInt::MAX), 1),
        Err(Error::Range)
    ));
    assert_eq!(
        send.reserve(a, v(VarInt::MAX - 1), 1).unwrap().commit(),
        VarInt::MAX
    );
    assert!(matches!(
        send.reserve(b, v(0), 1),
        Err(Error::ConnectionCredit)
    ));
    assert_eq!(send.used(), v(VarInt::MAX));
    assert_eq!(send.highest(b), Some(v(0)));
}

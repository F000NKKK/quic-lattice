use quic_lattice_model::{Direction, EndpointRole, MAX_STREAM_COUNT, StreamId, VarInt};
use quic_lattice_wire::{InitialCreditError as Error, decode_initial_credit};

fn v(value: u64) -> VarInt {
    VarInt::new(value).unwrap()
}

fn id(value: u64) -> StreamId {
    StreamId::from_varint(v(value))
}

#[test]
fn borrows_framing_and_maps_credit_from_the_advertising_peers_perspective() {
    let wire = [
        0x0f, 3, 0x04, 0x05, 0x06, // initial source CID, not flow credit
        0x04, 2, 0x40, 0x3f, // legal wider encoding of 63
        0x05, 1, 7, 0x06, 1, 8, 0x07, 1, 9, 0x08, 1, 3, 0x09, 1, 1,
    ];
    let decoded = decode_initial_credit(&wire).unwrap();
    assert_eq!(decoded.max_data, v(63));
    assert_eq!(decoded.opening_limit(Direction::Bidirectional), v(3));
    assert_eq!(decoded.opening_limit(Direction::Unidirectional), v(1));
    assert_eq!(decoded.send_limit(id(0), EndpointRole::Server), Some(v(8)));
    assert_eq!(decoded.send_limit(id(1), EndpointRole::Server), Some(v(7)));
    assert_eq!(decoded.send_limit(id(2), EndpointRole::Server), Some(v(9)));
    assert_eq!(decoded.send_limit(id(3), EndpointRole::Server), None);
    assert_eq!(decoded.send_limit(id(0), EndpointRole::Client), Some(v(7)));
    assert_eq!(decoded.send_limit(id(1), EndpointRole::Client), Some(v(8)));
}

#[test]
fn defaults_to_zero_and_validates_known_fields_exactly() {
    assert_eq!(
        decode_initial_credit(&[0x1f, 0]).unwrap().max_data,
        VarInt::ZERO
    );
    assert_eq!(
        decode_initial_credit(&[4, 1, 2, 4, 1, 3]),
        Err(Error::Duplicate(v(4)))
    );
    assert_eq!(decode_initial_credit(&[4, 2, 1]), Err(Error::Truncated));
    assert_eq!(
        decode_initial_credit(&[4, 2, 1, 2]),
        Err(Error::InvalidValue(v(4)))
    );
    assert_eq!(
        decode_initial_credit(&[4, 1, 0x40]),
        Err(Error::InvalidValue(v(4)))
    );
    assert_eq!(
        decode_initial_credit(&[4, 0]),
        Err(Error::InvalidValue(v(4)))
    );
    let mut limit = [0; 10];
    limit[0] = 9;
    limit[1] = 8;
    v(MAX_STREAM_COUNT).encode(&mut limit[2..]).unwrap();
    assert_eq!(
        decode_initial_credit(&limit)
            .unwrap()
            .opening_limit(Direction::Unidirectional),
        v(MAX_STREAM_COUNT)
    );
    v(MAX_STREAM_COUNT + 1).encode(&mut limit[2..]).unwrap();
    assert_eq!(decode_initial_credit(&limit), Err(Error::StreamCount(v(9))));
}

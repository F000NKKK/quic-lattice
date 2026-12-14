use quic_lattice_model::{
    Direction, EndpointRole, MAX_STREAM_COUNT, StreamId, StreamOpening,
    StreamOpeningError as Error, VarInt,
};
use quic_lattice_wire::{FlowCredit, FrameRef};

fn v(value: u64) -> VarInt {
    VarInt::new(value).unwrap()
}

fn id(value: u64) -> StreamId {
    StreamId::from_varint(v(value))
}

#[test]
fn decoded_credit_opens_only_the_appropriate_stream_class() {
    let mut bidi =
        StreamOpening::new(EndpointRole::Client, Direction::Bidirectional, v(0)).unwrap();
    let mut uni =
        StreamOpening::new(EndpointRole::Client, Direction::Unidirectional, v(1)).unwrap();
    assert_eq!(bidi.open_next(), Err(Error::StreamLimit));
    assert_eq!(uni.open_next(), Ok(id(2)));
    for bytes in [[0x12, 2], [0x12, 1]] {
        let (FrameRef::Credit(FlowCredit::MaxStreams { direction, count }), tail) =
            FrameRef::parse(&bytes).unwrap()
        else {
            panic!("expected MAX_STREAMS");
        };
        assert!(tail.is_empty());
        match direction {
            Direction::Bidirectional => bidi.increase_limit(count).unwrap(),
            Direction::Unidirectional => uni.increase_limit(count).unwrap(),
        }
    }
    assert_eq!(bidi.open_next(), Ok(id(0)));
    assert_eq!(bidi.open_next(), Ok(id(4)));
    assert_eq!(bidi.open_next(), Err(Error::StreamLimit));
    assert_eq!(uni.open_next(), Err(Error::StreamLimit));
}

#[test]
fn reordered_peer_ids_implicitly_open_lower_ids_and_never_wrap() {
    let mut peer =
        StreamOpening::new(EndpointRole::Server, Direction::Unidirectional, v(3)).unwrap();
    assert_eq!(peer.observe(id(11)), Ok(true));
    assert_eq!(peer.opened_count(), v(3));
    assert_eq!(peer.observe(id(3)), Ok(false));
    assert_eq!(peer.observe(id(7)), Ok(false));
    assert_eq!(peer.observe(id(15)), Err(Error::StreamLimit));
    assert_eq!(peer.observe(id(9)), Err(Error::WrongClass));
    assert_eq!(peer.observe(id(10)), Err(Error::WrongClass));
    assert_eq!(peer.opened_count(), v(3));
    assert_eq!(
        peer.increase_limit(v(MAX_STREAM_COUNT + 1)),
        Err(Error::CountRange)
    );
    assert_eq!(peer.limit(), v(3));
    peer.increase_limit(v(MAX_STREAM_COUNT)).unwrap();
    assert_eq!(peer.observe(id(VarInt::MAX)), Ok(true));
    assert_eq!(peer.opened_count(), v(MAX_STREAM_COUNT));
    assert_eq!(peer.open_next(), Err(Error::StreamLimit));
}

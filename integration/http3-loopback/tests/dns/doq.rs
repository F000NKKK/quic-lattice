use mem_materia::native::PoolError;
use quic_lattice_model::{
    BufferedConnectionReceive, ConnectionReceiveError, ContiguousReceiveStorage,
    PeerReceiveRegistrationError, ReceiveWindowStorage, VarInt,
};
use quic_lattice_platform::packet::ShortPeerReceiveError;

use super::{
    ANSWER, ConnectionReceive, ConnectionSend, Direction, Duration, EndpointRole, Instant,
    NativeProvider, Path, QUERY, Runtime, StreamId, StreamOpening, UdpBind, authenticate,
    decode_initial_credit, fixture,
};

// Two bidirectional streams, no unidirectional credit: DoQ has no HTTP control stream.
const CLIENT_PARAMS: &[u8] =
    b"\x0f\x08client00\x04\x02\x44\x00\x05\x02\x44\x00\x06\x02\x44\x00\x08\x01\x02";
const SERVER_PARAMS: &[u8] =
    b"\x00\x08initial0\x0f\x08server00\x04\x02\x44\x00\x05\x02\x44\x00\x06\x02\x44\x00\x08\x01\x02";

fn framed(message: &[u8], second: bool) -> Vec<u8> {
    let mut wire = u16::try_from(message.len()).unwrap().to_be_bytes().to_vec();
    wire.extend_from_slice(message);
    wire[2..4].fill(0);
    if second {
        // Keep the DNS labels the same length so existing question pointers stay valid.
        wire[15..22].copy_from_slice(b"another");
        if message.len() == ANSWER.len() {
            *wire.last_mut().unwrap() = 2;
        }
    }
    wire
}

fn consume_dns<W: ReceiveWindowStorage>(
    receive: &mut BufferedConnectionReceive<W>,
    id: StreamId,
    expected: &[u8],
) {
    let bytes = receive.stream(id).unwrap().front();
    assert_eq!(
        u16::from_be_bytes(bytes[..2].try_into().unwrap()) as usize,
        bytes.len() - 2
    );
    assert_eq!(bytes[2..4], [0, 0]);
    assert_eq!(bytes, expected);
    assert!(receive.consume(id, expected.len()));
    assert!(receive.stream(id).unwrap().is_finished());
}

#[test]
fn doq_zero_id_exchanges_complete_independently_on_authenticated_native_udp() {
    let mut scratch = fixture::Scratch::new();
    let (mut client, mut server) =
        fixture::peers_with_alpn(&mut scratch, CLIENT_PARAMS, SERVER_PARAMS, b"doq");
    let mut runtime = Runtime::new().unwrap();
    let provider = NativeProvider::new(runtime.handle().reactor().clone());
    runtime
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let local = "127.0.0.1:0".parse().unwrap();
            let client_socket = UdpBind::bind(&provider, local).await.unwrap();
            let server_socket = UdpBind::bind(&provider, local).await.unwrap();
            authenticate(
                &mut client,
                &mut server,
                &client_socket,
                &server_socket,
                b"doq",
            )
            .await;

            let client_credit =
                decode_initial_credit(server.tls().quic_transport_parameters().unwrap()).unwrap();
            let server_credit =
                decode_initial_credit(client.tls().quic_transport_parameters().unwrap()).unwrap();
            let mut opening = StreamOpening::new(
                EndpointRole::Client,
                Direction::Bidirectional,
                client_credit.opening_limit(Direction::Bidirectional),
            )
            .unwrap();
            let first = opening.open_next().unwrap();
            let second = opening.open_next().unwrap();
            assert_eq!([first.get(), second.get()], [0, 4]);
            let mut tx = Path::new(
                &client,
                &server,
                &client_socket,
                &server_socket,
                ConnectionSend::new(client_credit.max_data, 2),
                false,
            );
            let mut rx = Path::new(
                &server,
                &client,
                &server_socket,
                &client_socket,
                ConnectionSend::new(server_credit.max_data, 2),
                true,
            );
            let mut requests = BufferedConnectionReceive::new(client_credit.max_data, 2);
            let mut responses = ConnectionReceive::new(server_credit.max_data, 2);
            let (mut s0, mut s1) = ([0; 128], [0; 128]);
            let (mut ms0, mut ms1) = ([0; 16], [0; 16]);
            for (id, reply, reply_map) in [(first, &mut s0, &mut ms0), (second, &mut s1, &mut ms1)]
            {
                let client_limit = client_credit.send_limit(id, EndpointRole::Server).unwrap();
                let server_limit = server_credit.send_limit(id, EndpointRole::Client).unwrap();
                tx.send.register(id, client_limit).unwrap();
                rx.send.register(id, server_limit).unwrap();
                responses
                    .register(id, reply, reply_map, server_limit)
                    .unwrap();
            }
            let mut incoming = StreamOpening::new(
                EndpointRole::Client,
                Direction::Bidirectional,
                client_credit.streams_bidi,
            )
            .unwrap();
            let mut uni = StreamOpening::new(
                EndpointRole::Client,
                Direction::Unidirectional,
                client_credit.streams_uni,
            )
            .unwrap();
            let storage = || ContiguousReceiveStorage::new([0; 144], 128).unwrap();
            let first_request = framed(QUERY, false);
            let second_request = framed(QUERY, true);
            let first_answer = framed(ANSWER, false);
            let second_answer = framed(ANSWER, true);
            assert_ne!(first_request, second_request);
            assert_ne!(first_answer, second_answer);
            let original_lease = tx.incoming.try_acquire().unwrap().as_ref().as_ptr();
            let mut cursor = tx
                .exchange(first, 3, &first_request[3..], true)
                .await
                .into_retained_peer_receive()
                .unwrap();
            assert!(matches!(
                cursor.apply(
                    &mut requests,
                    EndpointRole::Server,
                    client_credit,
                    &mut incoming,
                    &mut uni,
                    |_| None
                ),
                Err(ShortPeerReceiveError::Registration(
                    PeerReceiveRegistrationError::Receive(ConnectionReceiveError::Capacity)
                ))
            ));
            assert_eq!(incoming.opened_count(), VarInt::ZERO);
            assert_eq!(requests.used(), VarInt::ZERO);
            assert!(tx.retained.try_park(cursor).is_ok());
            assert!(matches!(
                tx.incoming.try_acquire(),
                Err(PoolError::Exhausted)
            ));
            assert_eq!(
                tx.retained
                    .pending_mut()
                    .unwrap()
                    .apply(
                        &mut requests,
                        EndpointRole::Server,
                        client_credit,
                        &mut incoming,
                        &mut uni,
                        |id| {
                            assert_eq!(id, first);
                            Some(storage())
                        }
                    )
                    .unwrap(),
                first_request.len() - 3
            );
            drop(tx.retained.take().unwrap());
            assert_eq!(
                tx.incoming.try_acquire().unwrap().as_ref().as_ptr(),
                original_lease
            );
            requests
                .register_peer_storage(
                    second,
                    storage(),
                    EndpointRole::Server,
                    client_credit,
                    &mut incoming,
                )
                .unwrap();
            assert!(requests.stream(first).unwrap().front().is_empty());
            assert!(!requests.stream(first).unwrap().is_finished());
            tx.transmit(&mut requests, second, 0, &second_request, true)
                .await;
            consume_dns(&mut requests, second, &second_request);
            rx.transmit(&mut responses, second, 0, &second_answer, true)
                .await;
            consume_dns(&mut responses, second, &second_answer);
            assert!(responses.stream(first).unwrap().front().is_empty());
            assert!(!responses.stream(first).unwrap().is_finished());
            tx.transmit(&mut requests, first, 0, &first_request[..3], false)
                .await;
            consume_dns(&mut requests, first, &first_request);
            rx.transmit(&mut responses, first, 0, &first_answer, true)
                .await;
            consume_dns(&mut responses, first, &first_answer);
        })
        .unwrap();
}

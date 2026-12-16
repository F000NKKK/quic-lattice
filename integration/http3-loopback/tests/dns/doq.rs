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

fn consume_dns(receive: &mut ConnectionReceive<'_>, id: StreamId, expected: &[u8]) {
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
            let mut requests = ConnectionReceive::new(client_credit.max_data, 2);
            let mut responses = ConnectionReceive::new(server_credit.max_data, 2);
            let (mut c0, mut c1, mut s0, mut s1) = ([0; 128], [0; 128], [0; 128], [0; 128]);
            let (mut mc0, mut mc1, mut ms0, mut ms1) = ([0; 16], [0; 16], [0; 16], [0; 16]);
            for (id, req, req_map, reply, reply_map) in [
                (first, &mut c0, &mut mc0, &mut s0, &mut ms0),
                (second, &mut c1, &mut mc1, &mut s1, &mut ms1),
            ] {
                let client_limit = client_credit.send_limit(id, EndpointRole::Server).unwrap();
                let server_limit = server_credit.send_limit(id, EndpointRole::Client).unwrap();
                tx.send.register(id, client_limit).unwrap();
                rx.send.register(id, server_limit).unwrap();
                requests.register(id, req, req_map, client_limit).unwrap();
                responses
                    .register(id, reply, reply_map, server_limit)
                    .unwrap();
            }
            let first_request = framed(QUERY, false);
            let second_request = framed(QUERY, true);
            let first_answer = framed(ANSWER, false);
            let second_answer = framed(ANSWER, true);
            assert_ne!(first_request, second_request);
            assert_ne!(first_answer, second_answer);
            tx.transmit(&mut requests, first, 3, &first_request[3..], true)
                .await;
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

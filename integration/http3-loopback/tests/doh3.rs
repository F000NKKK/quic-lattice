#![cfg(all(
    any(target_os = "linux", target_os = "macos", target_os = "windows"),
    any(feature = "tls-rustls-ring", feature = "tls-rustls-aws-lc")
))]

use std::{
    alloc::Layout,
    time::{Duration, Instant},
};

use async_lattice::{io::OwnedBuffer, native::Runtime};
use http_lattice_http3_wire::{
    ControlOpening, ControlSettings, DATA_FRAME, FrameHeader, FrameRef, HEADERS_FRAME,
    UnidirectionalType,
    message::{Event, Limits, Receiver},
    qpack::{self, Field},
};
use http_lattice_model::Method;
use mem_materia::native::{PoolLease, SlabPool};
use quic_lattice_model::{
    AckHistory, BufferedConnectionReceive, ConnectionReceive, ConnectionSend,
    ConnectionTermination, Direction, EndpointRole, PacketNumber, PacketNumberWidth,
    ReceiveWindowStorage, StreamId, StreamOpening, VarInt,
};
use quic_lattice_platform::packet::{
    OwnedShortAdmission, RetainedPeerReceiveSlot, RustlsPacketOpener, RustlsPacketSealer,
    ShortDispatch, ShortHeader, receive_v1_short_owned, seal_v1_short_in_place,
};
use quic_lattice_wire::{FrameRef as QuicFrame, StreamFrameEncoder, decode_initial_credit};
use transport_lattice::{
    NativeProvider,
    platform::{UdpBind, UdpSocket},
};

#[path = "dns/doq.rs"]
mod doq;
#[path = "../../../crates/quic-lattice-platform/tests/native_handshake/fixture.rs"]
mod fixture;

const MIME: &[u8] = b"application/dns-message";
const SETTINGS_LIMIT: usize = 1024;
const LIMITS: Limits = Limits {
    frame: SETTINGS_LIMIT,
    fields: qpack::Limits {
        encoded: SETTINGS_LIMIT,
        decoded: SETTINGS_LIMIT,
    },
    body: 512,
};
// Both sides advertise 1024 bytes and one stream of each needed kind.
// The shared handshake fixture pads Initial datagrams to the QUIC minimum.
const CLIENT_PARAMS: &[u8] =
    b"\x0f\x08client00\x04\x02\x44\x00\x05\x02\x44\x00\x06\x02\x44\x00\x07\x02\x44\x00\x08\x01\x01\x09\x01\x01";
const SERVER_PARAMS: &[u8] =
    b"\x00\x08initial0\x0f\x08server00\x04\x02\x44\x00\x05\x02\x44\x00\x06\x02\x44\x00\x07\x02\x44\x00\x08\x01\x01\x09\x01\x01";
const QUERY: &[u8] =
    b"\x00\x2a\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
const ANSWER: &[u8] =
    b"\x00\x2a\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04\xc0\x00\x02\x01";

struct Path<'a, S> {
    from: &'a fixture::Peer<'a>,
    to: &'a fixture::Peer<'a>,
    tx: &'a S,
    rx: &'a S,
    send: ConnectionSend,
    history: AckHistory<4>,
    incoming: SlabPool,
    retained: RetainedPeerReceiveSlot<PoolLease>,
    termination: ConnectionTermination,
    next: u64,
    server: bool,
}

impl<'a, S: UdpSocket> Path<'a, S> {
    fn new(
        from: &'a fixture::Peer<'a>,
        to: &'a fixture::Peer<'a>,
        tx: &'a S,
        rx: &'a S,
        send: ConnectionSend,
        server: bool,
    ) -> Self {
        Self {
            from,
            to,
            tx,
            rx,
            send,
            history: AckHistory::new(),
            incoming: SlabPool::new(Layout::from_size_align(1400, 64).unwrap(), 1).unwrap(),
            retained: RetainedPeerReceiveSlot::new(),
            termination: ConnectionTermination::Open,
            next: 0,
            server,
        }
    }

    async fn transmit<W: ReceiveWindowStorage>(
        &mut self,
        receive: &mut BufferedConnectionReceive<W>,
        id: StreamId,
        offset: usize,
        source: &[u8],
        fin: bool,
    ) {
        let dispatch = self.exchange(id, offset, source, fin).await;
        assert_eq!(
            dispatch.apply_receive_frames(receive).unwrap(),
            source.len()
        );
    }

    async fn exchange(
        &mut self,
        id: StreamId,
        offset: usize,
        source: &[u8],
        fin: bool,
    ) -> ShortDispatch<PoolLease> {
        assert!(self.retained.can_admit());
        let header =
            ShortHeader::new(self.to.source, PacketNumberWidth::Two, false, false).unwrap();
        let offset = VarInt::new(offset as u64).unwrap();
        let frame = StreamFrameEncoder::new(id, offset, fin, source.len()).unwrap();
        let permit = self.send.reserve(id, offset, source.len()).unwrap();
        let mut packet = [0; 1400];
        let handshake_done = self.server && self.next == 0;
        let mut frames = &mut packet[header.payload_offset()..];
        if handshake_done {
            frames[0] = 0x1e; // QUIC v1 HANDSHAKE_DONE, which has no payload.
            frames = &mut frames[1..];
        }
        let (payload, _) = frame.prepare(frames).unwrap();
        payload.copy_from_slice(source);
        let number = PacketNumber::new(self.next).unwrap();
        let bytes = seal_v1_short_in_place(
            &header,
            number,
            frame.encoded_len() + usize::from(handshake_done),
            &mut packet,
            &RustlsPacketSealer(&self.from.application.as_ref().unwrap().local),
        )
        .unwrap();
        self.tx
            .send_to(&packet[..bytes], self.rx.local_addr().unwrap())
            .await
            .unwrap();
        permit.commit();
        self.next += 1;

        let mut lease = self.incoming.try_acquire().unwrap();
        let meta = self.rx.recv_from(lease.as_mut()).await.unwrap();
        assert_eq!(meta.peer, self.tx.local_addr().unwrap());
        assert!(!meta.truncated);
        let mut input = OwnedBuffer::new(lease);
        input.retain(0..meta.len).unwrap();
        let OwnedShortAdmission::New(packet) = receive_v1_short_owned(
            input,
            self.to.source,
            &mut self.history,
            false,
            &RustlsPacketOpener(&self.to.application.as_ref().unwrap().remote),
        )
        .unwrap() else {
            panic!("expected an authenticated fresh packet");
        };
        assert_eq!(packet.number(), number);
        let mut frames = packet.payload();
        if handshake_done {
            let (done, rest) = QuicFrame::parse(frames).unwrap();
            assert!(matches!(done, QuicFrame::HandshakeDone));
            frames = rest;
        }
        let (
            QuicFrame::Stream {
                id: got,
                offset: start,
                fin: end,
                data,
            },
            remaining,
        ) = QuicFrame::parse(frames).unwrap()
        else {
            panic!("expected QUIC STREAM")
        };
        assert_eq!((got, start, end), (id, offset, fin));
        assert!(remaining.is_empty());
        assert_eq!(data, source);
        packet
            .dispatch_termination(
                &mut self.termination,
                Duration::ZERO,
                Duration::from_secs(1),
            )
            .unwrap()
    }
}

fn encode_message(fields: &[Field<'_>], body: &[u8]) -> Vec<u8> {
    let mut head = Vec::new();
    qpack::encode(&mut head, fields, LIMITS.fields).unwrap();
    let mut wire = Vec::new();
    for (kind, contents) in [(HEADERS_FRAME, head.as_slice()), (DATA_FRAME, body)] {
        let header = FrameHeader::encode(kind, contents.len() as u64).unwrap();
        wire.extend_from_slice(header.as_bytes());
        wire.extend_from_slice(contents);
    }
    wire
}

fn control_settings(bytes: &[u8]) {
    let (kind, frames) = UnidirectionalType::parse(bytes).unwrap();
    assert_eq!(kind, UnidirectionalType::Control);
    let (frame, remaining) = FrameRef::parse(frames, SETTINGS_LIMIT).unwrap().unwrap();
    assert!(remaining.is_empty());
    let mut ctrl = ControlSettings::default();
    ctrl.accept(frame, 2).unwrap();
    let settings = ctrl.peer().unwrap();
    assert_eq!(settings.qpack_max_table_capacity(), 0);
    assert_eq!(
        settings.max_field_section_size(),
        Some(SETTINGS_LIMIT as u64)
    );
}

fn receive_request(bytes: &[u8]) -> &[u8] {
    let mut receiver = Receiver::request(LIMITS);
    let (
        Event::Request {
            method,
            target,
            headers,
        },
        rest,
    ) = receiver.receive(bytes).unwrap().unwrap()
    else {
        panic!("expected request HEADERS")
    };
    assert_eq!(method.as_str(), "POST");
    assert_eq!(target.as_str(), "/dns-query");
    assert_eq!(headers.get("host"), Some(b"localhost".as_slice()));
    assert_eq!(headers.get("content-type"), Some(MIME));
    assert_eq!(headers.get("accept"), Some(MIME));
    let (Event::Data(contents), rest) = receiver.receive(rest).unwrap().unwrap() else {
        panic!("expected request DATA")
    };
    receiver.finish(rest).unwrap();
    contents
}

fn receive_response(bytes: &[u8]) -> &[u8] {
    let mut receiver = Receiver::response(&Method::new("POST").unwrap(), LIMITS);
    let (Event::Response { status, headers }, rest) = receiver.receive(bytes).unwrap().unwrap()
    else {
        panic!("expected response HEADERS")
    };
    assert_eq!(status.as_u16(), 200);
    assert_eq!(headers.get("content-type"), Some(MIME));
    let (Event::Data(contents), rest) = receiver.receive(rest).unwrap().unwrap() else {
        panic!("expected response DATA")
    };
    receiver.finish(rest).unwrap();
    contents
}

async fn authenticate(
    client: &mut fixture::Peer<'_>,
    server: &mut fixture::Peer<'_>,
    client_socket: &impl UdpSocket,
    server_socket: &impl UdpSocket,
    alpn: &[u8],
) {
    let mut authenticated = false;
    for _ in 0..12 {
        let from_client = fixture::flight(client, server, client_socket, server_socket).await;
        let from_server = fixture::flight(server, client, server_socket, client_socket).await;
        if client.application.is_some()
            && server.application.is_some()
            && !client.tls().is_handshaking()
            && !server.tls().is_handshaking()
        {
            authenticated = true;
            break;
        }
        assert!(from_client || from_server, "TLS handshake stalled");
    }
    assert!(authenticated);
    assert!(client.reordered_handshake_seen());
    assert!(server.reordered_handshake_seen());
    assert_eq!(client.tls().alpn_protocol(), Some(alpn));
    assert_eq!(server.tls().alpn_protocol(), Some(alpn));
}

#[test]
fn doh3_query_and_answer_over_authenticated_native_loopback() {
    let mut scratch = fixture::Scratch::new();
    let (mut client, mut server) = fixture::peers(&mut scratch, CLIENT_PARAMS, SERVER_PARAMS);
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
                b"h3",
            )
            .await;

            let _retained_handshake_keys = (
                fixture::handshake_keys(&client),
                fixture::handshake_keys(&server),
            );
            let client_credit =
                decode_initial_credit(server.tls().quic_transport_parameters().unwrap()).unwrap();
            let server_credit =
                decode_initial_credit(client.tls().quic_transport_parameters().unwrap()).unwrap();
            let open = |role, direction, credit: quic_lattice_model::InitialCredit| {
                StreamOpening::new(role, direction, credit.opening_limit(direction))
                    .unwrap()
                    .open_next()
                    .unwrap()
            };
            let request_id = open(
                EndpointRole::Client,
                Direction::Bidirectional,
                server_credit,
            );
            let client_ctrl = open(
                EndpointRole::Client,
                Direction::Unidirectional,
                server_credit,
            );
            let server_ctrl = open(
                EndpointRole::Server,
                Direction::Unidirectional,
                client_credit,
            );
            assert_eq!(
                [request_id.get(), client_ctrl.get(), server_ctrl.get()],
                [0, 2, 3]
            );

            let mut c = Path::new(
                &client,
                &server,
                &client_socket,
                &server_socket,
                ConnectionSend::new(server_credit.max_data, 2),
                false,
            );
            let mut s = Path::new(
                &server,
                &client,
                &server_socket,
                &client_socket,
                ConnectionSend::new(client_credit.max_data, 2),
                true,
            );
            let new_limit = |id, role, credit: quic_lattice_model::InitialCredit| {
                credit.send_limit(id, role).unwrap()
            };
            let c_req = new_limit(request_id, EndpointRole::Server, server_credit);
            let s_req = new_limit(request_id, EndpointRole::Client, client_credit);
            let c_ctl = new_limit(client_ctrl, EndpointRole::Server, server_credit);
            let s_ctl = new_limit(server_ctrl, EndpointRole::Client, client_credit);
            c.send.register(request_id, c_req).unwrap();
            s.send.register(request_id, s_req).unwrap();
            c.send.register(client_ctrl, c_ctl).unwrap();
            s.send.register(server_ctrl, s_ctl).unwrap();
            let mut inbound_request = ConnectionReceive::new(server_credit.max_data, 2);
            let mut inbound_response = ConnectionReceive::new(client_credit.max_data, 2);
            let (mut c0, mut c1, mut s0, mut s1) = ([0; 1024], [0; 1024], [0; 1024], [0; 1024]);
            let (mut mc0, mut mc1, mut ms0, mut ms1) = ([0; 128], [0; 128], [0; 128], [0; 128]);
            inbound_request
                .register(request_id, &mut c0, &mut mc0, c_req)
                .unwrap();
            inbound_request
                .register(client_ctrl, &mut c1, &mut mc1, c_ctl)
                .unwrap();
            inbound_response
                .register(request_id, &mut s0, &mut ms0, s_req)
                .unwrap();
            inbound_response
                .register(server_ctrl, &mut s1, &mut ms1, s_ctl)
                .unwrap();

            let control = ControlOpening::new(Some(SETTINGS_LIMIT as u64)).unwrap();
            c.transmit(
                &mut inbound_request,
                client_ctrl,
                0,
                control.as_bytes(),
                false,
            )
            .await;
            s.transmit(
                &mut inbound_response,
                server_ctrl,
                0,
                control.as_bytes(),
                false,
            )
            .await;
            control_settings(inbound_request.stream(client_ctrl).unwrap().front());
            control_settings(inbound_response.stream(server_ctrl).unwrap().front());

            let send_query = encode_message(
                &[
                    Field::new(b":method", b"POST", false),
                    Field::new(b":scheme", b"https", false),
                    Field::new(b":authority", b"localhost", false),
                    Field::new(b":path", b"/dns-query", false),
                    Field::new(b"accept", MIME, false),
                    Field::new(b"content-type", MIME, false),
                    Field::new(b"content-length", QUERY.len().to_string().as_bytes(), false),
                ],
                QUERY,
            );
            c.transmit(&mut inbound_request, request_id, 3, &send_query[3..], true)
                .await;
            assert!(
                inbound_request
                    .stream(request_id)
                    .unwrap()
                    .front()
                    .is_empty()
            );
            assert!(!inbound_request.stream(request_id).unwrap().is_finished());
            c.transmit(&mut inbound_request, request_id, 0, &send_query[..3], false)
                .await;
            assert_eq!(
                receive_request(inbound_request.stream(request_id).unwrap().front()),
                QUERY
            );
            assert!(inbound_request.consume(request_id, send_query.len()));
            assert!(inbound_request.stream(request_id).unwrap().is_finished());

            let send_answer = encode_message(
                &[
                    Field::new(b":status", b"200", false),
                    Field::new(b"content-type", MIME, false),
                    Field::new(
                        b"content-length",
                        ANSWER.len().to_string().as_bytes(),
                        false,
                    ),
                ],
                ANSWER,
            );
            s.transmit(&mut inbound_response, request_id, 0, &send_answer, true)
                .await;
            let got = receive_response(inbound_response.stream(request_id).unwrap().front());
            assert_eq!(got, ANSWER);
            assert_eq!(got[..2], QUERY[..2]);
            assert_eq!(&got[got.len() - 4..], &[192, 0, 2, 1]);
            assert!(inbound_response.consume(request_id, send_answer.len()));
            assert!(inbound_response.stream(request_id).unwrap().is_finished());
            assert!(!inbound_request.stream(client_ctrl).unwrap().is_finished());
            assert!(!inbound_response.stream(server_ctrl).unwrap().is_finished());
        })
        .unwrap();
}

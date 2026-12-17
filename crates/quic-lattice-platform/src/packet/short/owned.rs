//! Keep authenticated 1-RTT bytes in the original Materia storage owner.

use core::{fmt, ops::Range};

use async_lattice::io::OwnedBuffer;
use quic_lattice_model::{AckAdmission, AckHistory, LocalConnectionIds, PacketNumber};
use quic_lattice_wire::{HeaderError, ShortHeaderRef};

use super::{
    LongPacketProtection, OpenedShortPacket, ReceiveShortPacketError, verify_routed_v1_short,
    verify_v1_short,
};

/// An authenticated, newly admitted 1-RTT plaintext in its original owner.
#[derive(Debug)]
pub struct OwnedShortPacket<B> {
    number: PacketNumber,
    spin: bool,
    plaintext: OwnedBuffer<B>,
}

impl<B: AsRef<[u8]>> OwnedShortPacket<B> {
    /// Full packet number in the Application Data space.
    pub const fn number(&self) -> PacketNumber {
        self.number
    }

    /// The authenticated latency spin bit.
    pub const fn spin(&self) -> bool {
        self.spin
    }

    /// Borrows the authenticated frames without exposing the header or tag.
    pub fn payload(&self) -> &[u8] {
        self.plaintext.as_ref()
    }

    /// Moves the plaintext view, retaining its original storage owner.
    pub fn into_payload(self) -> OwnedBuffer<B> {
        self.plaintext
    }
}

/// Ownership and admission result for one protected 1-RTT datagram.
#[derive(Debug)]
pub enum OwnedShortAdmission<B> {
    /// New packet retains the owner; plaintext is available exactly once per number.
    New(OwnedShortPacket<B>),
    /// Authenticated duplicate; its input owner has been released.
    Duplicate,
    /// Authenticated number below retained history; its owner has been released.
    TooOld,
}

/// Why an owned datagram was not admitted.
#[derive(Debug)]
pub enum OwnedShortError<E> {
    /// The same routing or authentication failure as in borrowed reception.
    Verification(ReceiveShortPacketError<E>),
    /// The crypto provider returned plaintext outside the owned datagram.
    PlaintextOutsideOwner,
}

impl<E: fmt::Display> fmt::Display for OwnedShortError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Verification(error) => fmt::Display::fmt(error, out),
            Self::PlaintextOutsideOwner => {
                out.write_str("QUIC plaintext does not borrow its datagram owner")
            }
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for OwnedShortError<E> {}

/// Opens a routed QUIC v1 datagram in its existing owner, then narrows the
/// Materia view to authenticated plaintext without copying or sharing.
/// The visible range must be exactly the received, nontruncated UDP payload.
/// A rejected or duplicate datagram releases the owner. Failed verification
/// or a broken provider range leaves the ACK history unchanged.
///
/// Routing, source/path validation, key selection and frame dispatch remain
/// the caller's responsibility. The provider must decrypt in place.
pub fn receive_v1_short_owned<
    P: LongPacketProtection,
    B: AsRef<[u8]> + AsMut<[u8]>,
    const N: usize,
>(
    mut datagram: OwnedBuffer<B>,
    destination: &[u8],
    history: &mut AckHistory<N>,
    expected_phase: bool,
    protection: &P,
) -> Result<OwnedShortAdmission<B>, OwnedShortError<P::Error>> {
    let input = datagram.as_mut();
    let base = input.as_ptr().addr();
    let packet = verify_v1_short(input, destination, history, expected_phase, protection)
        .map_err(OwnedShortError::Verification)?;
    let plaintext = OwnedPlaintext::checked(packet, base)?;
    plaintext.admit(datagram, history)
}

/// Per-connection 1-RTT settings selected after route and path policy.
pub struct ShortReceiveContext<'a, P, const N: usize> {
    /// Receive history for the selected connection and application space.
    pub history: &'a mut AckHistory<N>,
    /// Current key phase for this receive attempt.
    pub expected_phase: bool,
    /// Remote-direction packet protection for that phase and connection.
    pub protection: &'a P,
}

/// Why an existing-connection short datagram could not be opened.
#[derive(Debug)]
pub enum RoutedShortError<E> {
    /// The transport truncated the datagram, or its short prefix was invalid.
    Header(HeaderError),
    /// Protection or owned-range validation failed after selecting a route.
    Receive(OwnedShortError<E>),
}

impl<E: fmt::Display> fmt::Display for RoutedShortError<E> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(error) => fmt::Display::fmt(error, out),
            Self::Receive(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for RoutedShortError<E> {}

/// A short packet outcome associated with the existing connection selected for it.
#[derive(Debug)]
pub struct RoutedShortAdmission<'a, T, B> {
    /// Handle selected by the local destination-ID table.
    pub route: &'a T,
    /// Authentication and packet-number admission for that route.
    pub admission: OwnedShortAdmission<B>,
}

/// Routes and authenticates a short-only datagram in its existing owner.
/// The cleartext destination ID is parsed once. The caller selects path
/// policy, keys and history together via `select`, before any decryption.
/// A miss, policy refusal, or error drops the input owner. Only an authenticated
/// new packet exposes plaintext. The endpoint still owns key updates and
/// stateless-reset policy; coalesced long packets use the long-header path.
pub fn receive_routed_v1_short_owned<
    'r,
    's,
    T,
    P: LongPacketProtection + 's,
    B: AsRef<[u8]> + AsMut<[u8]>,
    const WIDTH: usize,
    const N: usize,
>(
    routes: &'r LocalConnectionIds<T, WIDTH>,
    datagram: OwnedBuffer<B>,
    truncated: bool,
    select: impl FnOnce(&'r T) -> Option<ShortReceiveContext<'s, P, N>>,
) -> Result<Option<RoutedShortAdmission<'r, T, B>>, RoutedShortError<P::Error>> {
    let destination = short_destination::<WIDTH>(datagram.as_ref(), truncated)
        .map_err(RoutedShortError::Header)?;
    let Some(route) = routes.lookup(destination) else {
        return Ok(None);
    };
    let Some(context) = select(route) else {
        return Ok(None);
    };
    let admission = admit_selected_short::<P, B, WIDTH, N>(datagram, context)
        .map_err(RoutedShortError::Receive)?;
    Ok(Some(RoutedShortAdmission { route, admission }))
}

/// An admitted short datagram and its exclusively borrowed live route.
#[derive(Debug)]
pub struct RoutedShortAdmissionMut<'a, T, B> {
    /// Selected connection, ready for application frame dispatch by the owner.
    pub route: &'a mut T,
    /// Authentication and packet-number admission for that route.
    pub admission: OwnedShortAdmission<B>,
}

/// Like [receive_routed_v1_short_owned], but the keys and ACK history may
/// belong directly to the live route. Selection enforces path policy before
/// decryption; the exclusive route borrow then returns with the admission.
pub fn receive_routed_v1_short_owned_mut<
    'r,
    T,
    P: LongPacketProtection,
    B: AsRef<[u8]> + AsMut<[u8]>,
    const WIDTH: usize,
    const N: usize,
>(
    routes: &'r mut LocalConnectionIds<T, WIDTH>,
    datagram: OwnedBuffer<B>,
    truncated: bool,
    select: impl for<'s> FnOnce(&'s mut T) -> Option<ShortReceiveContext<'s, P, N>>,
) -> Result<Option<RoutedShortAdmissionMut<'r, T, B>>, RoutedShortError<P::Error>> {
    let destination = short_destination::<WIDTH>(datagram.as_ref(), truncated)
        .map_err(RoutedShortError::Header)?;
    let Some(route) = routes.lookup_mut(destination) else {
        return Ok(None);
    };
    let Some(context) = select(route) else {
        return Ok(None);
    };
    let admission = admit_selected_short::<P, B, WIDTH, N>(datagram, context)
        .map_err(RoutedShortError::Receive)?;
    Ok(Some(RoutedShortAdmissionMut { route, admission }))
}

fn short_destination<const WIDTH: usize>(
    input: &[u8],
    truncated: bool,
) -> Result<&[u8], HeaderError> {
    if truncated {
        return Err(HeaderError::Truncated);
    }
    Ok(ShortHeaderRef::parse_v1(input, WIDTH)?.destination_id())
}

fn admit_selected_short<
    P: LongPacketProtection,
    B: AsRef<[u8]> + AsMut<[u8]>,
    const WIDTH: usize,
    const N: usize,
>(
    mut datagram: OwnedBuffer<B>,
    context: ShortReceiveContext<'_, P, N>,
) -> Result<OwnedShortAdmission<B>, OwnedShortError<P::Error>> {
    let input = datagram.as_mut();
    let base = input.as_ptr().addr();
    let opened = verify_routed_v1_short(
        input,
        WIDTH,
        context.history,
        context.expected_phase,
        context.protection,
    )
    .map_err(OwnedShortError::Verification)?;
    OwnedPlaintext::checked(opened, base)?.admit(datagram, context.history)
}

struct OwnedPlaintext {
    number: PacketNumber,
    spin: bool,
    range: Range<usize>,
}

impl OwnedPlaintext {
    fn checked<E>(packet: OpenedShortPacket<'_>, base: usize) -> Result<Self, OwnedShortError<E>> {
        let data = packet.payload();
        let start = data
            .as_ptr()
            .addr()
            .checked_sub(base)
            .ok_or(OwnedShortError::PlaintextOutsideOwner)?;
        if start < packet.header_len {
            return Err(OwnedShortError::PlaintextOutsideOwner);
        }
        let end = start
            .checked_add(data.len())
            .ok_or(OwnedShortError::PlaintextOutsideOwner)?;
        Ok(Self {
            number: packet.number(),
            spin: packet.spin(),
            range: start..end,
        })
    }

    fn admit<B: AsRef<[u8]>, E, const N: usize>(
        self,
        mut datagram: OwnedBuffer<B>,
        history: &mut AckHistory<N>,
    ) -> Result<OwnedShortAdmission<B>, OwnedShortError<E>> {
        datagram
            .retain(self.range)
            .map_err(|_| OwnedShortError::PlaintextOutsideOwner)?;
        Ok(match history.record(self.number) {
            AckAdmission::New => OwnedShortAdmission::New(OwnedShortPacket {
                number: self.number,
                spin: self.spin,
                plaintext: datagram,
            }),
            AckAdmission::Duplicate => OwnedShortAdmission::Duplicate,
            AckAdmission::TooOld => OwnedShortAdmission::TooOld,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::ShortDispatch;
    use core::time::Duration;
    use quic_lattice_model::ConnectionTermination;
    use quic_lattice_wire::{CloseKind, FrameError};

    fn authenticated<const N: usize>(bytes: [u8; N]) -> OwnedShortPacket<[u8; N]> {
        OwnedShortPacket {
            number: PacketNumber::new(0).unwrap(),
            spin: false,
            plaintext: OwnedBuffer::new(bytes),
        }
    }

    #[test]
    fn ordinary_frames_pass_only_while_open() {
        let mut state = ConnectionTermination::default();
        let pto = Duration::from_secs(1);
        let ShortDispatch::Application(packet) = authenticated([1])
            .dispatch_termination(&mut state, Duration::ZERO, pto)
            .unwrap()
        else {
            panic!("open state must preserve ordinary data");
        };
        assert_eq!(packet.payload(), &[1]);

        state.local_close_sent(Duration::ZERO, pto);
        assert!(matches!(
            packet.dispatch_termination(&mut state, pto, pto).unwrap(),
            ShortDispatch::Closing
        ));
        // Even incomplete frame data is discarded once the deadline expires.
        assert!(matches!(
            authenticated([0x1d])
                .dispatch_termination(&mut state, pto * 3, pto)
                .unwrap(),
            ShortDispatch::Discard
        ));
        assert_eq!(state, ConnectionTermination::Closed);
    }

    #[test]
    fn only_a_complete_frame_sequence_can_trigger_peer_close() {
        let mut state = ConnectionTermination::default();
        let pto = Duration::from_secs(1);
        let incomplete = authenticated([0x1d, 0, 0, 0x1d]);
        assert!(matches!(
            incomplete.dispatch_termination(&mut state, Duration::ZERO, pto),
            Err(FrameError::Truncated)
        ));
        assert!(state.allows_application());
        // A transport close followed by an application close: keep the first reason.
        let valid = authenticated([0x1c, 2, 6, 1, b'a', 0x1d, 0, 1, b'b', 0]);
        let ShortDispatch::PeerClosed(close) = valid
            .dispatch_termination(&mut state, Duration::ZERO, pto)
            .unwrap()
        else {
            panic!("expected authenticated close");
        };
        assert!(matches!(close.frame().kind, CloseKind::Transport { .. }));
        assert_eq!(close.frame().reason, b"a");
        assert_eq!(state, ConnectionTermination::Draining { until: pto * 3 });
    }
    #[test]
    fn path_responses_are_delivered_once_only_after_the_entire_packet_is_checked() {
        use quic_lattice_model::{PathChallenges, PathProof};

        let mut state = ConnectionTermination::Open;
        let mut probes = PathChallenges::<_, 2>::new();
        let pto = Duration::from_secs(1);
        let token = *b"12345678";
        probes
            .reserve(4, token, 1200, Duration::ZERO, pto)
            .unwrap()
            .commit();
        probes
            .reserve(8, *b"abcdefgh", 100, Duration::ZERO, pto)
            .unwrap()
            .commit();
        let invalid = authenticated(*b"\x1b12345678\x1d");
        assert!(matches!(
            invalid.dispatch_path_control(
                &mut state,
                Duration::ZERO,
                pto,
                &mut probes,
                |_| panic!("incomplete packet cannot validate a path")
            ),
            Err(FrameError::Truncated)
        ));
        let mut storage = *b"\x01\x1b12345678\x1babcdefgh\x1b12345678\x00";
        let good = OwnedShortPacket {
            number: PacketNumber::new(0).unwrap(),
            spin: false,
            plaintext: OwnedBuffer::new(&mut storage[..]),
        };
        let base = good.payload().as_ptr();
        let mut proofs = Vec::new();
        let ShortDispatch::Application(owned) = good
            .dispatch_path_control(&mut state, Duration::ZERO, pto, &mut probes, |proof| {
                proofs.push(proof)
            })
            .unwrap()
        else {
            panic!("expected application packet")
        };
        assert_eq!(
            proofs,
            [
                PathProof {
                    path: 4,
                    minimum_mtu: true
                },
                PathProof {
                    path: 8,
                    minimum_mtu: false
                },
            ]
        );
        assert!(core::ptr::eq(owned.payload().as_ptr(), base));
        assert_eq!(
            owned.payload(),
            b"\x01\x1b12345678\x1babcdefgh\x1b12345678\x00"
        );
    }

    #[test]
    fn a_close_takes_precedence_over_a_matching_path_response() {
        use quic_lattice_model::PathChallenges;
        let pto = Duration::from_secs(1);
        let token = *b"12345678";
        for mut state in [
            ConnectionTermination::Open,
            ConnectionTermination::Closing { until: pto },
        ] {
            let mut probes = PathChallenges::<_, 1>::new();
            probes
                .reserve(4, token, 1200, Duration::ZERO, pto)
                .unwrap()
                .commit();
            let open = state.allows_application();
            let packet = if open {
                authenticated(*b"\x1b12345678\x1d\x00\x00")
            } else {
                authenticated(*b"\x1b12345678\x00\x00\x00")
            };
            let dispatched = packet
                .dispatch_path_control(&mut state, Duration::ZERO, pto, &mut probes, |_| {
                    panic!("closed connection must not validate paths")
                })
                .unwrap();
            if open {
                assert!(matches!(dispatched, ShortDispatch::PeerClosed(_)));
            } else {
                assert!(matches!(dispatched, ShortDispatch::Closing));
            }
            assert!(
                probes
                    .accept_authenticated_response(&token, Duration::ZERO)
                    .is_some()
            );
        }
    }
}

#[cfg(test)]
mod receive_tests {
    use super::*;
    use core::time::Duration;
    use quic_lattice_model::{
        ConnectionReceive, ConnectionReceiveError, ConnectionTermination, StreamId, VarInt,
    };

    fn admitted(bytes: &[u8]) -> OwnedShortPacket<&[u8]> {
        OwnedShortPacket {
            number: PacketNumber::new(0).unwrap(),
            spin: false,
            plaintext: OwnedBuffer::new(bytes),
        }
    }

    #[test]
    fn opening_peer_streams_lends_the_wire_id_and_retries_without_another_admission() {
        use quic_lattice_model::{
            BufferedConnectionReceive, Direction, EndpointRole, InitialCredit,
            PeerReceiveRegistrationError, StreamOpening,
        };

        let number = |x| VarInt::new(x).unwrap();
        let bidi = StreamId::new(0).unwrap();
        let uni = StreamId::new(2).unwrap();
        let local = EndpointRole::Server;
        let peer = EndpointRole::Client;
        let offered = InitialCredit {
            max_data: number(8),
            bidi_remote: number(4),
            uni: number(3),
            streams_bidi: number(2),
            streams_uni: number(1),
            ..Default::default()
        };
        let mut bidi_open =
            StreamOpening::new(peer, Direction::Bidirectional, offered.streams_bidi).unwrap();
        let mut uni_open =
            StreamOpening::new(peer, Direction::Unidirectional, offered.streams_uni).unwrap();
        let mut receiver = BufferedConnectionReceive::new(offered.max_data, 2);
        let mut termination = ConnectionTermination::Open;
        let timeout = Duration::from_secs(1);
        // A one-byte bidi frame followed by a receive-only stream opened by RESET.
        let first = admitted(b"\x0a\x00\x01x\x04\x02\x07\x02")
            .dispatch_termination(&mut termination, Duration::ZERO, timeout)
            .unwrap();
        let mut progress = first.peer_receive_progress();
        let mut bd = [0; 4];
        let mut bm = [0; 1];
        let mut ld = [0; 3];
        let mut lm = [0; 1];
        let mut first_storage = Some((&mut bd[..], &mut bm[..]));
        assert!(matches!(
            progress.apply(
                &mut receiver,
                local,
                offered,
                &mut bidi_open,
                &mut uni_open,
                |id| {
                    if id == bidi {
                        first_storage.take()
                    } else {
                        assert_eq!(id, uni);
                        None
                    }
                }
            ),
            Err(super::super::ShortPeerReceiveError::Registration(
                PeerReceiveRegistrationError::Receive(ConnectionReceiveError::Capacity)
            ))
        ));
        assert_eq!(receiver.used(), number(1));
        assert_eq!(bidi_open.opened_count(), number(1));
        assert_eq!(uni_open.opened_count(), VarInt::ZERO);
        assert!(receiver.stream(uni).is_none());
        let mut second_storage = Some((&mut ld[..], &mut lm[..]));
        assert_eq!(
            progress
                .apply(
                    &mut receiver,
                    local,
                    offered,
                    &mut bidi_open,
                    &mut uni_open,
                    |id| {
                        assert_eq!(id, uni);
                        second_storage.take()
                    }
                )
                .unwrap(),
            1
        );
        assert_eq!(receiver.stream(bidi).unwrap().front(), b"x");
        assert_eq!(receiver.stream(uni).unwrap().reset_code().unwrap().get(), 7);
        assert_eq!(uni_open.opened_count(), number(1));
        assert_eq!(receiver.used(), number(3));

        assert_eq!(
            progress
                .apply(
                    &mut receiver,
                    local,
                    offered,
                    &mut bidi_open,
                    &mut uni_open,
                    |_| { panic!("completed cursor must not walk its payload again") }
                )
                .unwrap(),
            0
        );
        let closed = admitted(b"\x0a\x04\x01y\x1d\x00\x00")
            .dispatch_termination(&mut termination, Duration::ZERO, timeout)
            .unwrap();
        assert_eq!(
            closed
                .apply_peer_receive_frames(
                    &mut receiver,
                    local,
                    offered,
                    &mut bidi_open,
                    &mut uni_open,
                    |_| panic!("terminal packet must not acquire storage")
                )
                .unwrap(),
            0
        );
        assert_eq!(bidi_open.opened_count(), number(1));
        assert_eq!(receiver.used(), number(3));
    }

    #[test]
    fn retained_receive_can_move_between_calls_without_losing_partial_accounting() {
        use quic_lattice_model::{
            BufferedConnectionReceive, Direction, EndpointRole, InitialCredit,
            PeerReceiveRegistrationError, StreamOpening,
        };

        let number = |x| VarInt::new(x).unwrap();
        let local = EndpointRole::Server;
        let peer = EndpointRole::Client;
        let offered = InitialCredit {
            max_data: number(8),
            bidi_remote: number(4),
            uni: number(3),
            streams_bidi: number(1),
            streams_uni: number(1),
            ..Default::default()
        };
        let mut bidi =
            StreamOpening::new(peer, Direction::Bidirectional, offered.streams_bidi).unwrap();
        let mut uni =
            StreamOpening::new(peer, Direction::Unidirectional, offered.streams_uni).unwrap();
        let mut receiver = BufferedConnectionReceive::new(offered.max_data, 2);
        let mut termination = ConnectionTermination::Open;
        let timeout = Duration::from_secs(1);
        let payload = b"\x0a\x00\x01x\x04\x02\x07\x02";
        let mut pending = admitted(payload)
            .dispatch_termination(&mut termination, Duration::ZERO, timeout)
            .unwrap()
            .into_retained_peer_receive()
            .unwrap();
        assert_eq!(pending.packet().payload().as_ptr(), payload.as_ptr());
        assert!(!pending.is_complete());

        let mut data = [0; 8];
        let mut bitmap = [0; 1];
        let mut first = Some((&mut data[..], &mut bitmap[..]));
        assert!(matches!(
            pending.apply(&mut receiver, local, offered, &mut bidi, &mut uni, |id| {
                if id == StreamId::new(0).unwrap() {
                    first.take()
                } else {
                    assert_eq!(id, StreamId::new(2).unwrap());
                    None
                }
            }),
            Err(super::super::ShortPeerReceiveError::Registration(
                PeerReceiveRegistrationError::Receive(ConnectionReceiveError::Capacity)
            ))
        ));
        assert!(!pending.is_complete());
        assert_eq!(receiver.used(), number(1));
        let mut queue = std::collections::VecDeque::from([pending]);
        let mut pending = queue.pop_front().unwrap();

        let mut other = [0; 8];
        let mut other_bitmap = [0; 1];
        let mut second = Some((&mut other[..], &mut other_bitmap[..]));
        assert_eq!(
            pending
                .apply(&mut receiver, local, offered, &mut bidi, &mut uni, |id| {
                    assert_eq!(id, StreamId::new(2).unwrap());
                    second.take()
                })
                .unwrap(),
            1
        );
        assert!(pending.is_complete());
        assert_eq!(
            pending
                .apply(
                    &mut receiver,
                    local,
                    offered,
                    &mut bidi,
                    &mut uni,
                    |_| unreachable!()
                )
                .unwrap(),
            0
        );
        assert_eq!(receiver.used(), number(3));
        assert_eq!(pending.into_packet().payload().as_ptr(), payload.as_ptr());

        let closing = admitted(b"\x1d\x00\x00")
            .dispatch_termination(&mut termination, Duration::ZERO, timeout)
            .unwrap();
        assert!(matches!(
            closing.into_retained_peer_receive(),
            Err(super::super::ShortDispatch::PeerClosed(_))
        ));
    }

    #[test]
    fn read_admission_honors_peer_close_and_stream_reset_without_false_eof() {
        let id = StreamId::new(0).unwrap();
        let limit = VarInt::new(8).unwrap();
        let mut bytes = [0; 8];
        let mut bitmap = [0; 1];
        let mut receiver = ConnectionReceive::new(limit, 1);
        receiver
            .register(id, &mut bytes, &mut bitmap, limit)
            .unwrap();
        let mut state = ConnectionTermination::Open;
        let pto = Duration::from_secs(1);

        // A trailing frame that cannot be parsed must never reach receive.
        assert!(
            admitted(b"\x0a\x00\x01x\x1d")
                .dispatch_termination(&mut state, Duration::ZERO, pto)
                .is_err()
        );
        assert_eq!(receiver.used(), VarInt::ZERO);
        let reset = admitted(b"\x0a\x00\x01x\x05\x00\x01\x04\x00\x02\x03")
            .dispatch_termination(&mut state, Duration::ZERO, pto)
            .unwrap();
        assert_eq!(reset.apply_receive_frames(&mut receiver).unwrap(), 1);
        assert_eq!(receiver.used(), VarInt::new(3).unwrap());
        let stream = receiver.stream(id).unwrap();
        assert!(stream.front().is_empty());
        assert_eq!(stream.reset_code().unwrap().get(), 2);
        assert!(!stream.is_finished());

        let unknown = admitted(b"\x0b\x04\x01x")
            .dispatch_termination(&mut state, Duration::ZERO, pto)
            .unwrap();
        assert!(matches!(
            unknown.apply_receive_frames(&mut receiver),
            Err(super::super::ShortStreamReceiveError::Receive(
                ConnectionReceiveError::UnknownStream
            ))
        ));
        let closing = admitted(b"\x0b\x04\x01x\x1d\x00\x00")
            .dispatch_termination(&mut state, Duration::ZERO, pto)
            .unwrap();
        assert_eq!(closing.apply_receive_frames(&mut receiver).unwrap(), 0);
        assert_eq!(receiver.used(), VarInt::new(3).unwrap());
    }
}

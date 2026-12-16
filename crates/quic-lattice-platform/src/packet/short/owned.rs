//! Keep authenticated 1-RTT bytes in the original Materia storage owner.

use core::fmt;

use async_lattice::io::OwnedBuffer;
use quic_lattice_model::{AckAdmission, AckHistory, PacketNumber};

use super::{LongPacketProtection, ReceiveShortPacketError, verify_v1_short};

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
    let number = packet.number();
    let spin = packet.spin();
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
    datagram
        .retain(start..end)
        .map_err(|_| OwnedShortError::PlaintextOutsideOwner)?;

    Ok(match history.record(number) {
        AckAdmission::New => OwnedShortAdmission::New(OwnedShortPacket {
            number,
            spin,
            plaintext: datagram,
        }),
        AckAdmission::Duplicate => OwnedShortAdmission::Duplicate,
        AckAdmission::TooOld => OwnedShortAdmission::TooOld,
    })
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

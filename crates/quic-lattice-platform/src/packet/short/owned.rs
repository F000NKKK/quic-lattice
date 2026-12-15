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

use core::time::Duration;

use quic_lattice_model::VarInt;
use quic_lattice_wire::{IdleTimeoutError, TransportParameterError, decode_max_idle_timeout};

#[test]
fn uses_zero_for_absence_and_exact_milliseconds_for_any_legal_width() {
    assert_eq!(decode_max_idle_timeout(&[]), Ok(Duration::ZERO));
    assert_eq!(
        decode_max_idle_timeout(&[0x0f, 0, 0x01, 1, 0]),
        Ok(Duration::ZERO)
    );
    assert_eq!(
        decode_max_idle_timeout(&[0x40, 0x01, 2, 0x40, 100, 0x09, 1, 4]),
        Ok(Duration::from_millis(100))
    );
    let greatest = [0x01, 8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    assert_eq!(
        decode_max_idle_timeout(&greatest),
        Ok(Duration::from_millis(VarInt::MAX))
    );
}

#[test]
fn refuses_duplicate_known_ids_and_nonexact_values() {
    assert_eq!(
        decode_max_idle_timeout(&[0x01, 1, 0, 0x40, 0x01, 1, 2]),
        Err(IdleTimeoutError::Duplicate)
    );
    for malformed in [&[0x01, 0][..], &[0x01, 1, 0x40], &[0x01, 2, 0, 0]] {
        assert_eq!(
            decode_max_idle_timeout(malformed),
            Err(IdleTimeoutError::InvalidValue)
        );
    }
}

#[test]
fn a_valid_timeout_does_not_hide_a_broken_later_parameter_boundary() {
    assert_eq!(
        decode_max_idle_timeout(&[0x01, 1, 7, 0x3f, 2, 0x03]),
        Err(IdleTimeoutError::Framing(
            TransportParameterError::TruncatedValue
        ))
    );
}

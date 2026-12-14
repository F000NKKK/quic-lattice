use std::iter::FusedIterator;

use quic_lattice_wire::{TransportParameterError as Error, TransportParameters};

fn assert_fused<T: FusedIterator>(_it: &T) {}

#[test]
fn yields_wire_order_and_borrows_each_exact_range() {
    // Includes an unknown ID in an allowed wider encoding and a zero-length value.
    let bytes = [4, 1, 0x17, 0x40, 0x3f, 0, 0x0f, 2, 0xdb, 0xda];
    let mut params = TransportParameters::new(&bytes);
    assert_fused(&params);
    for (id, value) in [(4, 2..3), (0x3f, 6..6), (0x0f, 8..10)] {
        let parameter = params.next().unwrap().unwrap();
        assert_eq!(parameter.id.get(), id);
        assert_eq!(parameter.value, &bytes[value.clone()]);
        assert_eq!(parameter.value.as_ptr(), bytes[value].as_ptr());
    }
    assert!(params.next().is_none());
    assert!(params.next().is_none());
}

#[test]
fn stops_after_one_boundary_error_without_guessing_the_next_parameter() {
    for (suffix, error) in [
        (&[0x40][..], Error::TruncatedId),
        (&[0x1f], Error::TruncatedLength),
        (&[0x1f, 0x40], Error::TruncatedLength),
        (&[0x1f, 3, 0x04, 0], Error::TruncatedValue),
        (
            &[
                0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x04, 0,
            ],
            Error::TruncatedValue,
        ),
    ] {
        let mut bytes = vec![4, 1, 2];
        bytes.extend_from_slice(suffix);
        let mut params = TransportParameters::new(&bytes);
        assert_eq!(params.next().unwrap().unwrap().value, [2]);
        assert_eq!(params.next(), Some(Err(error)));
        assert_eq!(params.next(), None);
        assert_eq!(params.next(), None);
    }
}

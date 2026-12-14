//! Runtime-independent QUIC types and provider contracts. No engine is selected.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Checked RFC 9000 identifiers, application error codes and wire integers.
pub use quic_lattice_model as model;
/// Replaceable endpoint, connection and stream provider contracts.
pub use quic_lattice_platform as platform;
/// Borrowed version-independent QUIC wire prefixes.
pub use quic_lattice_wire as wire;

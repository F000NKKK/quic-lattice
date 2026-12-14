# QUIC Lattice

Runtime-independent QUIC model and replaceable engine contracts for the
Lattice networking stack. The first slice models stream IDs and application
error codes and defines authenticated endpoints and independently owned
stream directions over Async Lattice I/O.

This does not implement complete QUIC packets, encryption/handshake, recovery,
congestion control, or an engine. No crate opens sockets or chooses an
executor. A real provider is required for interoperation.

- `quic-lattice-model`: checked identifiers, packet-number reconstruction, bounded ACK history, receive reassembly and borrowed variable-length integer codec, no dependencies.
- `quic-lattice-platform`: endpoint, connection and stream contracts.
- `quic-lattice-wire`: borrowed RFC 8999 long and short header prefixes and version-list views; borrowed v1 Initial, 0-RTT and Handshake boundaries; borrowed PADDING, PING, ACK, CRYPTO, STREAM and HANDSHAKE_DONE frames; bounded ACK, ACK_ECN and CRYPTO encoding.
- `quic-lattice`: one facade for all layers.

[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html), sections 2.1, 16 and
20.2, defines the identifier classes and integer/code limits.

MPL-2.0. Rust edition 2024.

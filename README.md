# QUIC Lattice

Runtime-independent QUIC model and replaceable engine contracts for the
Lattice networking stack. The first slice models stream IDs and application
error codes and defines authenticated endpoints and independently owned
stream directions over Async Lattice I/O.

This implements selected QUIC v1 packet and frame operations, not a complete
handshake, recovery, congestion control, or connection engine. No crate opens
sockets or chooses an executor.

- `quic-lattice-model`: checked identifiers, packet-number reconstruction, bounded ACK history, receive reassembly and borrowed variable-length integer codec, no dependencies.
- `quic-lattice-platform`: endpoint, connection and stream contracts.
- `quic-lattice-wire`: borrowed RFC 8999 long and short header prefixes and version-list views; borrowed v1 Initial, 0-RTT and Handshake boundaries; borrowed PADDING, PING, ACK, CRYPTO, STREAM and HANDSHAKE_DONE frames; bounded ACK, ACK_ECN and CRYPTO encoding.
- `quic-lattice`: one facade for all layers.

[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html), sections 2.1, 16 and
20.2, defines the identifier classes and integer/code limits.

MPL-2.0. Rust edition 2024.

The platform's length-bounded long-packet receive path uses the common wire
parser and packet-number model. Select `tls-rustls-ring` or
`tls-rustls-aws-lc` to open packets with remote-direction keys from TLS
Lattice. This is not a UDP driver, QUIC connection or HTTP/3 implementation.

The receive admission API can also take a per-space ACK history and will
only deliver plaintext for new packet numbers after successful verification.
A Linux loopback test exercises the receive path via native Transport and
Async Lattice; no connection establishment or retransmission engine is implied.

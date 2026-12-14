# QUIC Lattice architecture

[Русский](ARCHITECTURE.ru.md) · [Overview](README.md) · [Shared rules](RULES.md)

## Dependency direction

- `model` owns bounded protocol state and invariants: packet numbers, ACK
  ranges, per-stream reassembly, byte accounting and stream opening.
  It does not depend on the wire, transport, TLS or runtime.
- `wire` depends on `model`. It interprets packet/frame bytes, validates
  structural lengths and returns borrowed views. Parsing is not authentication.
- `platform` defines provider ports over the shared async I/O contract.
  Its optional packet-protection adapter uses `model`, `wire` and TLS Lattice
  keys. It does not open UDP sockets or schedule work.
- The facade re-exports these interfaces. Integration tests inject Async
  Lattice and native Transport Lattice; no production driver is selected.

## Ownership and effects

On send, the caller owns the packet buffer. STREAM encoding validates the
length, writes the header and lends a mutable payload range. The packet
adapter can seal that same buffer; Transport owns socket output. Send
credit is preflighted and committed after successful output; an abandoned
reservation does not commit credit. This is separate from loss recovery
and retransmission scheduling.

On receive, the caller retains the datagram allocation. The wire parser
bounds a packet before the TLS adapter removes protection. Verified
payloads borrow packet storage. Reassembly stores out-of-order bytes in
caller-provided storage; ready slices can be borrowed until consumed.
Structural parsing, authentication, flow control and application delivery
have separate boundaries.

Only a future connection driver will own handshake progression, stream
lifecycle, loss recovery, pacing, path state and socket scheduling.

A shared wire iterator borrows each parameter value, preserves wire order and
stops at a malformed boundary. The credit decoder uses it to project six initial
flow-control values from a borrowed TLS
transport-parameter block. The caller must authenticate TLS and validate the other
transport parameters before applying peer limits.

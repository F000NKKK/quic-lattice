<div align="center">

# QUIC Lattice

### QUIC v1 model, borrowed wire codecs and replaceable transport ports

[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.100-lightgrey.svg)](Cargo.toml)

**English** · [Русский](README.ru.md)

[Features](#features) · [Verification](#verification) · [Quick start](#quick-start) · [Architecture](#architecture) · [Limits](#limits)

</div>

---

## Overview

QUIC Lattice supplies reusable QUIC v1 building blocks. It does **not**
select an executor, open sockets, or ship a production QUIC connection
driver. Models can be used without a network or cryptography provider.
Platform and native fixtures use published Async/Materia 0.5.0 and the
canonical Cap Potentia 0.1.0 capability engine through these foundations.

## Features

| Layer | What it owns |
| --- | --- |
| Model | Typed stream IDs, application codes, packet-number reconstruction, bounded ACK history, bounded send journal, per-path RTT estimates, loss and probe deadlines, packet/time loss thresholds, receive reassembly and final-size validation, byte credit and stream-opening limits. |
| Wire | Borrowed invariant headers and packet boundaries; ACK/ACK_ECN, CRYPTO, STREAM, MAX_DATA, MAX_STREAM_DATA and MAX_STREAMS. A STREAM writer lends the payload range inside the caller's packet buffer. |
| Platform | Endpoint and stream ports, authenticated long/short packet opening and in-place sealing. Select `tls-rustls-ring` or `tls-rustls-aws-lc` to use TLS Lattice keys. |
| Facade | One entry point to the three layers without starting background work. |

## Verification

The portable model and wire codec can be built separately. Linux
loopback tests use native UDP to exchange authenticated TLS 1.3 CRYPTO
fragments out of order, negotiate `h3` and carry 1-RTT STREAM data.
Authenticated 1-RTT ACKs in both directions update the RTT estimate and
clear the probe deadline for the acknowledged sends. When an ACK is
withheld, the native timer fires, the sender transmits an encrypted
PING, and the next probe interval doubles until a fresh ACK arrives.
A second loopback test drops a STREAM datagram and confirms that a later
ACK triggers replay of the missing bytes in a fresh encrypted packet,
without charging the connection credit again.
The separate [HTTP/3 loopback fixture](integration/http3-loopback) exchanges
a DNS question and answer over authenticated native UDP, using the HTTP
Lattice codec. It exchanges control-stream SETTINGS and reassembles an
out-of-order request. These are test drivers, not a production HTTP/3
client. The platform's reusable 1-RTT stream packet path now seals a
STREAM in caller-owned storage, commits credit after UDP acceptance and
admits authenticated incoming packet numbers only once. The native
platform test exercises a cancelled draft, a duplicate datagram and an
empty FIN. RFC packet vectors also exercise packet protection byte for byte.

The same native test seals the reverse ACK straight into the datagram and
records the accepted send without creating a packet in flight.

Native ACK tests also use peer-advertised ACK timing from the authenticated TLS extension. The parser borrows the extension bytes, applies RFC defaults, and rejects duplicate or out-of-range timing fields.

A dedicated native UDP test keeps one pending server TLS session across Initial reads. A reordered ClientHello is fed exactly once; a duplicate or failed tag cannot advance TLS.

The native UDP fixture also receives directly into a Materia lease, opens the short packet in place, and moves the original owner into a plaintext view. The fixture checks pointer identity even when the UDP payload starts after reserved headroom. Stream reassembly into its separate receive window is not included in this zero-copy guarantee.

The wire layer also reads and writes RESET_STREAM and STOP_SENDING in caller storage. The receive model charges an authenticated reset’s final size once and keeps cancellation distinct from a clean FIN. A native UDP fixture verifies the encrypted RESET_STREAM path; the driver still owns stream scheduling and retransmission.

Connection close frames distinguish transport and application codes; received reason bytes are borrowed. A native UDP test sends an encrypted application close and drives the peer from draining to closed. A production driver still owns the socket, close retransmission policy and path checks.

After authenticating a pending route, `receive_routed_v1_short_owned_mut` can select the path, remote keys and ACK history directly from the driver's mutable live entry. Native loopback checks the first STREAM/FIN and releases a duplicate without handing its frames to the application. This is a driver primitive, not a complete endpoint.

The application disposition can pass STREAM and RESET_STREAM to the connection's registered receive windows through `apply_receive_frames`. This composes existing flow-credit and reassembly rules; FIN alone cannot make a missing prefix readable. The driver still registers streams, applies other controls, and handles errors before releasing reads.

Drivers can use `read_into` on a registered receive direction to distinguish data, pending, clean EOF and reset. Reads reuse the stream ring and preserve cumulative flow-control accounting.

After verifying a peer opening frame, the driver can register a receive direction with `register_peer`. It validates the class and cumulative stream count, uses locally advertised byte credit, and advances the opening watermark only once storage is installed.

Use `ShortDispatch::apply_peer_receive_frames` when the driver owns stream storage: it admits the ID from the authenticated STREAM or RESET_STREAM, then applies the frame. A temporarily occupied pool can be retried on the retained disposition without admitting the UDP packet again.

If transient storage pressure is expected, retain `peer_receive_progress()` with the admitted packet. It resumes at the refused frame and reports bytes accepted across attempts once, without reapplying earlier frames.

A driver queue can transfer an admitted packet into `RetainedPeerReceive` with `into_retained_peer_receive`. The queue owns the original datagram lease and its resume position together; no borrowed cursor crosses queue ownership.

A driver can retain receive state without borrowing its own fields: `BufferedConnectionReceive` accepts the existing owned receive-window storage, including a pool lease. Borrowed `ConnectionReceive` still uses the same implementation.

An admitted owned short packet can apply termination before handing any
frames to the application. A close retains the original owner for its
reason; ordinary packets received during closing or draining cannot reach
application processing.

## Quick start

Pin the Git revision in application manifests. No TLS feature is needed
for the wire codec.

```sh
cargo add quic-lattice --git https://github.com/F000NKKK/quic-lattice \
  --rev eed6d733575c7752ce615e17a4dd54729bf22b47
```

```rust
use quic_lattice::{model::{StreamId, VarInt}, wire::{FrameRef, StreamFrameEncoder}};

let mut packet = [0; 32];
let frame = StreamFrameEncoder::new(StreamId::new(0).unwrap(), VarInt::ZERO, true, 3).unwrap();
let (payload, _) = frame.prepare(&mut packet).unwrap();
payload.copy_from_slice(b"dns");
let (decoded, tail) = FrameRef::parse(&packet[..frame.encoded_len()]).unwrap();
assert!(tail.is_empty());
assert!(matches!(decoded, FrameRef::Stream { data: b"dns", fin: true, .. }));
```

For the local test suite, run `cargo test --workspace --all-features`.

## Architecture

[Ports, state and buffer ownership](ARCHITECTURE.md) · [Engineering rules](RULES.md) · [Contributor entry point](AGENTS.md)

## Limits

No production handshake or stream lifecycle driver, packet loss recovery,
congestion control, Retry, key updates, stateless reset or HTTP/3.
Reassembly bounds and connection credit do not replace those components.
Borrowed frame views and in-place packet protection are not a claim of
zero-copy across UDP, TLS and application delivery.

Protocol references: [RFC 8999](https://www.rfc-editor.org/rfc/rfc8999) ·
[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000) ·
[RFC 9001](https://www.rfc-editor.org/rfc/rfc9001).

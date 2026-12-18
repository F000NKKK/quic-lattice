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

The per-path anti-amplification model implements the 3× UDP payload allowance
from [RFC 9000 §8.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1).
Attribute an incoming datagram once before accounting for its packets. Preflight
the entire outgoing datagram and debit it after confirmed socket admission;
abandoning an unsent reservation does not spend the allowance. The caller
owns routing, length/attribution, validation, and congestion control. A fresh
unvalidated address pair never inherits the previous path's allowance.

Standalone Initial/Handshake CRYPTO sends share one layout calculation for
wire encoding and admission. The complete padded length reserves path credit
and one ACK-eliciting send record before sealing. Only a confirmed UDP send
commits both and returns the exact CRYPTO offset/length for recovery. The
caller retains the TLS output and owns congestion admission and retransmission.

The optional per-space CRYPTO flight holder associates validated ACK/loss
reports with the exact TLS byte ranges. It reuses the bounded packet journal
and processes range metadata in linear passes; the driver still owns the
TLS byte buffer, duplicate-range policy, and scheduling a retry.

Standalone Handshake ACKs encode directly in the outgoing datagram, without
PADDING or a PTO obligation. UDP acceptance commits both the complete path
charge and exact send history. Initial ACK padding policy remains separate.

A standalone client Initial ACK pays for the 1200-byte datagram floor;
server Initial ACK-only datagrams may be shorter. Padded ACKs occupy an
in-flight slot but create neither a CRYPTO range nor a PTO obligation
([RFC 9000 §14.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1),
[RFC 9002 §2](https://www.rfc-editor.org/rfc/rfc9002.html#section-2)).

The long-packet receive adapter preflights every ACK against the exact send
history before any ranges retire or CRYPTO reaches TLS. A malformed later
frame or unsent number cannot partially acknowledge an earlier frame.

The pending TLS owner can use `wait_for_receive_with_issued` to retire expired
original aliases and their pending issued hints together, keeping the same
pinned receive. It does not touch the live issued-CID index.

The same socket loop can call `wait_for_receive_or_driver_deadline` with its
earliest loss, probe or other driver deadline. One timer turn reports expired
aliases and whether the driver deadline is due, before the driver acts on
recovery. A probe that wakes before expiry preserves the pending owner, and
the receive remains pinned for the next turn. The driver still selects its
deadlines, owns recovery actions, and sends packets.

Once TLS completes, `promote_issued_initial_tls` uses that issued hint and
the same generation to move TLS state to reserved live storage. It returns
the handshake permit and removes the original alias and all its pending
issued hints. A live-capacity refusal does not consume any of them.

Drivers can use `promote_issued_initial_tls_into` to publish an established
route of their own type in that same reserved slot. Once authenticated TLS
and the owner generation are verified, the conversion takes the unique
owner. A driver that no longer needs Initial receive storage can return its
lease right there without taking the just-published live entry back out.

The issued-CID Handshake dispatcher can select keys, receive storage and
the exact send flight together for the same live generation. Wrong path,
expired or stale generation, and duplicate numbers cannot dispatch recovery.
The issued-CID Initial dispatcher can also reconcile the exact outbound
Initial flight while using the original route’s keys, history, and TLS state.
It does not create another handshake or extend its original deadline.

The flight can borrow exact retained TLS output for its packet-number space
and seal it again under a fresh number. Missing bytes or a different space
are refused before send admission. The driver still owns the TLS storage,
loss policy and scheduling.

A pending route can drain a single TLS batch at its current encryption level
and CRYPTO offset. Rustls key changes apply to future bytes, not the batch
returned alongside the keys. A batch that exceeds the retained byte budget
fails the route; promoting a session still requires peer authentication.

Once retained, a batch can lend one bounded chunk for its first transmission.
A successful atomic UDP send commits the cursor, path allowance and exact
sent range together. A definitely unsent draft leaves that chunk pending;
the next seal uses a fresh packet number if protection already took place.
Finishing the cursor does not retire the batch: recovery can still borrow
its original bytes until their ACKs or retirement. Its retry entry only
borrows the already submitted prefix and uses the loss receipt to select
the original range. It never advances the first-transmission cursor.

The endpoint driver can hold one bounded output queue per route generation.
A full queue leaves TLS untouched, and an acknowledged batch frees its
slot only after the driver has taken the key transition. A queue does not
choose retransmission deadlines or send datagrams.
For a due probe timeout, the long-packet flight can select a still-retained
CRYPTO range without first declaring the original packet lost. The probe
uses a new packet number and needs a free journal slot and path allowance. A
one-datagram TLS probe draft commits its send record and advances shared
backoff together only after UDP acceptance. Dropping an unsent draft leaves
the timer, journal and allowance untouched; a protected number is not reused.
The driver can draft directly from the route queue: the timer picks a live
space and its flight picks an outstanding range across retained batches.
The batch used for first sends is not a recovery cursor.
Once the driver confirms key retirement, it can retire that flight, its queued
CRYPTO and timer inputs together and reset probe backoff without dropping any
other level. A pending TLS key change must be taken before this operation.

The route feeds authenticated ACK callbacks into its batch. Only distinct
submitted bytes count toward release, including out-of-order ACKs and
overlapping retries. The batch also retains any untaken key change. A fully
acknowledged range is skipped by loss retry selection and probes even when
an older packet carrying those bytes remains outstanding.
Partial ACKs use a lazy bitmap bounded by one bit per retained byte, rounded up to a whole byte.

The PATH_CHALLENGE and PATH_RESPONSE codecs borrow exactly eight data bytes
from the received packet and write directly to the outgoing packet buffer.
The driver must supply unpredictable challenges, select the outgoing path and
padding, and match responses to the original challenge; a decoded frame does
not certify a path. See [RFC 9000 §8.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2).


A bounded pending-challenge table correlates authenticated responses with
the originally challenged path, regardless of the path on which a response
arrives. It registers tokens after socket admission and consumes each valid
response once. A challenge smaller than 1200 bytes can validate the address
but does not prove the minimum path MTU. Validation policy and deadlines
remain with the driver.

The owned short-packet dispatcher can emit path proofs after checking the
whole frame sequence and giving connection close priority. It scans the
validated suffix again only when a response is present, leaving the packet
owner intact. The driver applies the resulting proof to its path state.

The conservative outbound selector keeps one active path and at most one
staged replacement. Address-only proof lifts the candidate's amplification
limit for a full-sized probe without moving application traffic. A matching
minimum-MTU proof promotes the candidate and yields the old path handle.
The driver owns preconditions for staging, fresh connection IDs, and route
retention/recovery state.

NEW_CONNECTION_ID and RETIRE_CONNECTION_ID are wire views. An advertisement
borrows its ID and reset token and checks their bounds before exposure, along
with the ordering of its sequence and retirement fields. The driver owns the
bounded set of live IDs, uniqueness/retirement policy, and socket lookup.
See [RFC 9000 §§19.15–19.16](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.15).

The model's bounded table also retains peer-issued outbound IDs and binds
an ID to one driver-supplied path. It checks the post-retirement active
count before changing the table and reports retirement notices into storage
provided by the driver. Once a sequence is below the accepted watermark,
reordered advertisements cannot restore it. Local ID issuance and routing
lookup remain separate.

The local ID index bounds existing-connection routing entries. Long-header
lookup reads the v1 invariant destination field; short-header lookup uses
the endpoint's known ID width. A route is only a candidate handle, not
an authenticated packet. Unknown IDs, truncation, zero-ID connections and
version negotiation are left to endpoint policy; no lookup creates state.

For a protected long packet on an existing connection, the route and packet
boundary are projected together from the first prefix. Its returned destination
ID borrows the issued table key so subsequent coalesced packets can check that
exact ID, even when several aliases select the same connection. The first
packet and untouched suffix remain in the receive buffer; the caller selects
the per-space keys and admission history. The bound suffix can skip a
different-ID long packet with a known boundary. An undelimitable long
packet ends that suffix. A terminal short packet must use the same exact
ID and the selected connection's application-space keys.

The first-client-Initial preflight for a server checks the UDP payload
minimum, original destination ID length, and that the packet contains its
own protection sample before a caller sees the borrowed IDs and token.
It splits out the original packet and suffix without owning a listener,
choosing Retry policy, or authenticating the address. Post-Retry attempts use
a separate policy and must not go through the first-attempt entry point.
With either selected Rustls provider the server can apply caller policy and
open the first Initial before committing connection state. The original DCID
selects Initial keys; successful packet protection does not verify address
ownership. The result retains both key directions for the eventual session
and borrows plaintext and suffix from the original receive buffer. Socket
ownership, Retry, TLS session creation and ACK admission remain with the driver.

## Protected stream packets

The Application Data dispatcher can reject a wrong destination ID before
opening a packet, then authenticate and admit its number against the caller's
existing ACK history before delivering frames. The receiver neither accepts
new paths nor manages key updates. The stream writer preflights packet size
and flow credit before sealing directly into the caller's datagram buffer.
A non-wrapping allocator owns packet numbers across key phases; a failed
or abandoned seal never reissues a number. The returned datagram holds its
STREAM credit reservation until the driver commits confirmed UDP admission.
The driver still owns sent-number validation, packet scheduling, retransmission
bytes, stream lifecycle and congestion control.

An admitted owned short packet can apply connection termination before it is
handed to an application dispatcher. The check borrows the decoded frames and
transfers the original owner when returning a close reason. It validates only
the supported frame sequence, does not schedule an ACK or a response, and does
not replace the driver's path, packet-number or retransmission policy.

The ACK-only writer borrows validated ranges and encodes them into the final
datagram buffer. It records a number only after UDP accepts the send, without
occupying a flight slot or arming PTO. It refuses to add PADDING to meet an
unusual protection sample size, because PADDING belongs to bytes in flight.

The owned short receive path consumes a narrowed Materia datagram, verifies it in place, and returns a narrower plaintext range of the same owner. Rejected, duplicate and too-old datagrams release their storage without delivering frames. Callers must bound the visible bytes to the actual nontruncated datagram; UDP routing and stream reassembly remain separate.

The long-packet receive boundary can split a structurally valid packet from
the rest of a coalesced datagram before selecting keys and checking its tag.
Rejecting a bounded packet does not discard or mutate the borrowed suffix.
A structural failure gives no usable boundary. The optional destination
check runs before key selection and skips mismatched packets without
mutating their bytes. The driver selects the expected destination and
continues to enforce path, packet space and tag verification.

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

The loss-threshold model classifies one outstanding packet using verified
ACK evidence from the same packet number space and caller-supplied RTT
estimates. A separate per-path RTT estimator accepts eligible local ACK
timestamps, caps peer delay only after handshake confirmation, and does not
adjust the sample below the raw minimum. Variation uses the previous smoothed
estimate ([RFC 9002 erratum 7539](https://www.rfc-editor.org/errata/eid7539)).
The borrowed TLS transport-parameter projection validates ACK timing separately from other parameters. Each peer has its own exponent and maximum delay. Recovery ignores delay in Initial and Handshake, applies the negotiated cap to confirmed Application Data, and uses the same cap for its probe deadline.

The driver owns ACK eligibility evidence, path selection, clocks and scheduling.
A separate bounded send journal per number space retains in-flight metadata,
applies verified ACK ranges before loss assessment, and returns the earliest
loss deadline in the driver's monotonic epoch. Backpressure never evicts an
outstanding packet. The ACK range cursor borrows wire bytes and passes directly
to the journal; range order is checked before mutation, with no intermediate
collection. The journal reports whether the frame's largest retained packet
was newly acknowledged and whether any newly acknowledged packet elicited an
ACK. Exact journals validate skipped numbers; otherwise the driver does.
The driver filters path evidence and
owns frame replay.
A pure recovery timer selector prefers pending time-threshold loss detection to PTO and computes
probe deadlines with shared backoff. It reads the journal's most recent
ack-eliciting send while any ack-eliciting packet is outstanding. Padding
alone does not keep PTO active; ACK and loss both retire that obligation.
The selector excludes Application Data PTO before
handshake confirmation and does not arm a blocked server's PTO. The driver owns
key transitions, idle timeout and the actual probe send. The connection-wide
backoff model counts completed probe rounds and applies validated ACK and
key-discard transitions; reading a deadline never advances it.
See [RFC 9002 §6.1](https://www.rfc-editor.org/rfc/rfc9002#section-6.1).

Exact send history keeps a bounded list of skipped ranges from packet zero.
It rejects ACKs for unsent numbers before RTT or loss updates. It refuses a
new gap before UDP submission when its budget is exhausted rather than
forgetting old gaps. A STREAM datagram can reserve both flow credit and a
journal entry, committing both only after the send is accepted.

A portable path recovery coordinator applies valid ACK ranges to the selected
space, takes an RTT sample from newly acknowledged metadata, updates backoff,
and checks loss with the new estimate. The same loss entry point serves a
time-threshold timer event. Authentication, path routing and timer scheduling
are still driver responsibilities.

The wire layer projects one exact `max_idle_timeout` varint from the TLS
extension without allocation. Duplicate offers or invalid TLV boundaries
are rejected. The connection idle model keeps an independent deadline from the smaller
nonzero idle-timeout offer, with a floor of three current PTO intervals.
Only a processed peer packet or the first successfully sent ack-eliciting
packet after a receive restarts it. ACK-only sends and repeated probes do not
extend an unresponsive connection. The driver supplies authenticated peer
parameters and schedules or retires the connection; the model sends no
keepalives and owns no socket.

Only a future connection driver will own handshake progression, stream
lifecycle, loss recovery, pacing, path state and socket scheduling.

A shared wire iterator borrows each parameter value, preserves wire order and
stops at a malformed boundary. The credit decoder uses it to project six initial
flow-control values from a borrowed TLS
transport-parameter block. The caller must authenticate TLS and validate the other
transport parameters before applying peer limits.

For a UDP datagram containing only a short packet, the owned receive path
selects a known route and then obtains path authorization, keys and the ACK
history from the caller together. It parses the cleartext destination ID only
once and admits authenticated plaintext in the same Materia lease. Unknown
routes and paths refused by policy do not reach cryptography. This entry point
does not create sessions, handle a coalesced long-header datagram, or schedule
the connection driver.


## Executable workspace boundaries

The four-crate graph is checked by [scripts/check_architecture.py](scripts/check_architecture.py).
Model has no dependencies; wire depends only on Model. Platform uses the
Async contracts, Model and Wire, with optional TLS packet-protection support.
Native Async, Transport and rcgen are target-specific development dependencies.
The facade re-exports these three layers and forwards named Ring/AWS-LC
profiles; defaults stay empty. The policy checks declared normal/dev/build
edges, targets, optionality, workspace identity and requested/default features.
New declarations require explicit architecture review.

The independent architecture workflow uses the Rust 1.100 workspace MSRV.
Run from the root with Python 3 and Cargo:

```sh
python3 scripts/check_architecture.py --self-test
python3 scripts/check_architecture.py
```

This declaration check does not establish authentication, packet correctness,
transitive dependency identity or a production QUIC connection driver.

### Starting server TLS

Once policy has reserved a connection and fresh Initial CRYPTO storage,
the opened first packet can start server TLS and feed its CRYPTO bytes in
one operation. The caller publishes the route and records its first packet
number only after successful startup. The same receive window is retained
for later Initial fragments. No socket, Retry policy or ACK scheduling is
created by this operation.

A listener can use QUIC handshake slots backed by Async Lattice's semaphore.
Framing is checked before reserving a slot; a full or closed listener drops
this new attempt without running admission policy or deriving packet keys.
A reserved slot follows the opening result into the pending TLS session.
Dropping the result or a failed, cancelled or completed handshake returns
capacity. The driver owns handshake deadlines, established-connection limits
and all packet routing; this gate does not maintain a waiting queue.

The client-chosen original destination ID is not a locally issued CID.
During pre-Retry startup an endpoint may keep temporary original-Initial
aliases scoped to the exact local/peer UDP address pair. A separate bounded
index owns the aliases, tracks absolute handshake deadlines and rejects
duplicate/expired registrations without disturbing existing routes. The
first packet's framing and existing lookup borrow receive bytes. The socket
driver schedules eviction, selects session keys and authenticates packets.

After an admitted first packet, `start_pending_tls` returns the packet
and the pending value for the original-Initial route. That value owns the
same TLS session, keys, receive window, verified packet-number history and
handshake permit. Subsequent packets feed that window only once; a tag
failure leaves the route healthy, whereas a verified CRYPTO/TLS error
requires retiring the route. The owner performs route registration, packet
transmission and handshake promotion.

Use `ContiguousReceiveStorage` to move one exclusive buffer lease into
`BufferedRustlsCryptoReceive`. The library splits data and presence bits
without a self-reference, retains the lease during multi-datagram TLS
reassembly, and returns it on route expiry or retirement. The older borrowed
slices use the same receive-window state machine. A 4096-byte window needs
512 more bytes for the bitmap; only the bitmap is reset on reuse.

`receive_initial_tls` is the synchronous socket-owner receive step for
pre-Retry Initials. On a miss it applies policy, opens the packet, then
provisions TLS and storage; only successful startup registers the exact
original ID. On a live alias it uses the held session without either
callback. The owner still supplies the UDP socket, drives TLS output,
and separately promotes the route to a locally issued CID.

The owner reads the earliest pending expiry from `OriginalInitialRoutes::next_deadline`
and can use it alongside its receive wait. Refresh that deadline after an
admission, promotion or retirement. A timer wake calls `evict_expired`,
which drops due handshake permits even when the UDP socket is idle and
leaves later handshakes alone. No timer or background task is created by
the index.

`wait_for_receive` combines that timer with the owner's pinned datagram
receive. If expiry wins, the owner can poll the same receive again without
cancelling an in-flight backend operation. If polling the receive completed
it as a deadline passed, the returned datagram is kept and is routed using
the current time. No socket or task is owned by this helper.

For a later Initial on a pending path, `route_mut` lends that existing
connection and its bounded unopened packet to the socket owner. The owner
verifies the packet before advancing the resident connection; the index
retains the alias and its original deadline. `PendingInitial::context_mut`
does not release admission capacity. Missing and expired routes expose no
mutable state. This is not established-CID dispatch or an endpoint driver.

The socket owner can instead call `try_route_or_open_mut` to combine the
existing-state borrow and the fresh admission path without parsing the
first packet twice. Existing and expired aliases still precede capacity
checks and new-admission policy. A match does not authenticate the packet;
on a miss the verified-first-packet result holds one pending permit.

## Canonical foundation identities

The platform uses Async 0.5.0 and returns the canonical Materia `Buffer`
without copying. Native tests use published Materia 0.5.0. Transport and
TLS pins agree with this runtime. CI checks the resolved graph of both the
workspace and the separately locked HTTP/3 integration for one published
identity per Async, Materia and Cap Potentia package. Capability sets and
requirements belong to Cap Potentia 0.1.0; QUIC's protocol model and wire
codec stay independent. The HTTP/3 fixture retains the wire-only HTTP pin
and patches its QUIC model to the local workspace.

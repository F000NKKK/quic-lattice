# HTTP/3 over authenticated QUIC loopback

```sh
cargo test --locked --manifest-path integration/http3-loopback/Cargo.toml --test doh3
cargo test --locked --manifest-path integration/http3-loopback/Cargo.toml \
  --test doh3 --no-default-features --features tls-rustls-aws-lc
```

This standalone test sends a DNS-over-HTTPS POST over native UDP on
`127.0.0.1`. The client trusts only the generated certificate for
`localhost`. Both peers negotiate TLS 1.3 and ALPN `h3`, exchange SETTINGS
on separate control streams and exchange a DNS query and answer on the same
bidirectional QUIC stream. The request's final fragment arrives before its
prefix; the stream cannot expose bytes across that gap. The reply returns
the original question and the test A record for `example.com`.

The test drives the existing TLS, packet, flow-credit and stream primitives
explicitly. It does not expose a QUIC connection provider or a DNS resolver
backend. It doesn't test arbitrary peers, general retransmission on this
path, connection reuse or performance. The TLS flight helper is shared with
the QUIC platform tests. The standalone workspace uses the current checkout's
QUIC crates. Its local Cargo patch gives the pinned HTTP codec that same QUIC
model, so both sides use one `VarInt` type. The override is test-only and does
not change the production dependency graph.

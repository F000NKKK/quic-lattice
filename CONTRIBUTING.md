# Contributing to quic-lattice

Read [AGENTS.md](AGENTS.md), [RULES.md](RULES.md) and
[ARCHITECTURE.md](ARCHITECTURE.md) before proposing a change.

## Development

- Keep domain contracts independent of platform and runtime. Preserve canonical
  types, explicit capabilities, ownership and compatibility.
- Prefer borrowing and small changes. Explain unavoidable allocations and
  copies; benchmark performance claims with a reproducible baseline.
- Include regression tests, public rustdoc and synchronized English/Russian
  documentation. Check manifest features and crate-local package contents.
- Run the applicable format, clippy, test, rustdoc and package checks from CI.
  Verify native platforms separately; privileged tests must be isolated and
  restore original state. Do not claim unrun checks succeeded.

Open a focused pull request with the rationale, affected contracts,
verification commands and remaining limitations. Do not publish releases or
change public API compatibility without authorization.

Contributions are licensed under [MPL-2.0](LICENSE).

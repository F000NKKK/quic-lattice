# AGENTS.md — quic-lattice

Read [RULES.md](RULES.md) first. It defines the common architecture,
ownership and performance rules for Lattice and Materia.

## Domain boundary

QUIC models, wire codecs, and connection/provider contracts; no implicit runtime.
Keep model/core independent of platform and runtime. Follow the actual
workspace's architecture; do not create layers solely for symmetry.

## Workflow

1. Read the README, architecture, manifests, tests and active task/ADR
   where available. Inspect existing behavior before designing a change.
2. Researcher: identify contracts, dependencies, tests and performance risks.
3. Architect: choose the smallest compatible design; document public API,
   ownership and dependency changes before implementation.
4. Implementer: change the bounded slice, add tests and rustdoc, update
   English/Russian docs and package metadata where affected.
5. Reviewer: independently inspect code, feature matrix, safety, and evidence.
   Record commands, results, unresolved risks and the next step.

Use the existing project tracker when configured; do not invent issue IDs.
Do not declare unrun checks successful. Preserve unrelated changes and
require authorization for release, breaking API changes or history rewrites.

## Required reading and verification

- [RULES.md](RULES.md)
- [ARCHITECTURE.md](ARCHITECTURE.md), when present
- [README.md](README.md) and its language counterpart
- Cargo manifests and the repository's CI workflow

Verify with rustfmt, supported feature combinations, tests, clippy, rustdoc
and package checks as appropriate. For native code validate each platform
separately. Prefer borrowed access, explicit lease transfer, no unnecessary
allocation or flattening, and measurements for performance claims.

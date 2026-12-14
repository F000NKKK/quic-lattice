# Repository agent workflow

The authoritative entry point is [AGENTS.md](../AGENTS.md).
The shared architecture, ownership, performance and verification rules are
in [RULES.md](../RULES.md). Read the current [architecture](../ARCHITECTURE.md)
and any repository-specific task or ADR before editing.

| Role | Deliverable |
|---|---|
| Researcher | Existing behavior, dependencies, tests, evidence and gaps |
| Architect | Domain boundaries, ownership model, compatibility and design |
| Implementer | Bounded code, tests, rustdoc, manifests and bilingual docs |
| Reviewer | Independent review, verification evidence and unresolved risks |
| Primary | Task reconciliation and handoff |

Keep the audit in the configured tracker or task record. Do not invent
tracker IDs, benchmark results or successful checks. This file is a workflow
guide, not a permission configuration; no sandbox or approval behavior
is changed.

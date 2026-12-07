---
name: cybersec-architecture
description: "Map trust boundaries and review security architecture changes."
---

# Security architecture

1. Read the architecture documentation, manifests, services and existing integration tests. Separate observed facts from assumptions.
2. Map actors, sensitive data, services, queues and storage. At each boundary identify who controls the input, who authorizes it and what enforces the decision.
3. State the invariant before proposing changes. The same tenant or ownership constraint must hold through the server, persistence and background work.
4. Compare the smallest viable changes for caller compatibility, migration costs, availability, telemetry and rollback. Record material decisions and alternatives in an ADR.
5. Use ordinary tests with synthetic data to check compatibility and isolation. Deliver the dependency map, pending decisions, change sequence and acceptance evidence.

## Reference material

- [Architecture decision records](references/decisions.md)
- [Disciplined agentic engineering: spec-first design, TDD, state graphs and sandboxing](references/foundations-agentic-engineering-tdd-and-graphs.md)

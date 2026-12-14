# Documentation index

## Architecture and plans

- [As-built architecture](ARCHITECTURE.md) and [platform roadmap](ROADMAP.md).
- [Owner decisions](DECISIONS.md): dated records, including 2026-12-14 PQ/agility/TLS/Trino/priority/Java decisions.
- [Post-quantum and crypto-agility plan](PQ-PLAN.md): evidence, per-hop changes, profiles, tests and acceptance gates.
- [Complete Java-removal roadmap](JAVA-REMOVAL-ROADMAP.md): organization inventory, candidates, gaps and exit criteria.
- [Phase A TLS plan/evidence](TLS-PLAN.md), [identity evaluation](IDP-BAKEOFF.md), [authorization platform](AUTHZ-PLATFORM-PLAN.md), [Phase D plan](PHASE-D-PLAN.md).
- [T13 qualification](T13.md), [Sail evidence](SAIL-EVIDENCE.md), [authorization evaluation](AUTHZ-EVALUATION.md).

## Transition diagrams (2026-12-14)

These distinguish source-reviewed current capability from proposed architecture;
none asserts measured PQ negotiation or an approved engine replacement.

- Current TLS/crypto hop map: [SVG](diagrams/pq-current.svg), [editable Markdown/Mermaid](diagrams/pq-current.md).
- Target hybrid map, including Trino nginx ingress: [SVG](diagrams/pq-target.svg), [source](diagrams/pq-target.md).
- Profile selection, fail-closed startup and evidence flow: [SVG](diagrams/crypto-profiles.svg), [source](diagrams/crypto-profiles.md).
- Conditional Java-free target: [SVG](diagrams/java-removal.svg), [source](diagrams/java-removal.md).

Existing architecture diagrams remain historical/as-built views:
[TLS](diagrams/lakehouse-tls-architecture.svg),
[identity](diagrams/lakehouse-identity-architecture.svg),
[authorization evaluation](diagrams/lakehouse-authorization-evaluation.svg),
[Phase D target](diagrams/lakehouse-phase-d-target.svg),
[catalog gateway](diagrams/catalog-gateway.svg),
[enforcing connector](diagrams/catalog-gateway-connector.svg).

The new SVGs are hand-authored vector documents with equivalent Mermaid source.
Keep both representations synchronized; rendering tools are not project dependencies.

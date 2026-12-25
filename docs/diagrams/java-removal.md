# Java-removal target — owner direction (2026-12-20/24)

Rendered companion: [java-removal.svg](java-removal.svg). Keep hand-authored SVG
and this Mermaid source synchronized. Owner-selected direction; implementation
and cutover remain unqualified. Self-hosted first; designed for a later managed service.

```mermaid
flowchart LR
    U[Non-Java clients] -->|hybrid TLS 1.3 + JWT| N[nginx / admission]
    R[Rauthy] -->|JWT / JWKS, profile-driven| N
    N --> E[Own Rust service on Apache DataFusion]
    E -->|in-engine row filters / masks / user identity REQUIRED| A[davit: Cedar authz + audit]
    E -->|catalog authorization + constrained STS| C[Catalog gateway]
    C --> L[Own Iceberg REST catalog later + OpenLineage]
    L --> D[(PostgreSQL)]
    A --> D
    L -->|per-issue STS| S[SeaweedFS]
    E -->|short-lived scoped credentials| S
    P[PyIceberg / Connect client-only] --> C
    X[Separate graph migration / retirement gate] -.-> Y[Native graph or PostgreSQL if qualified]
    J[Retire Trino + Java plugins + keytool + Keycloak fallback] -.-> Q[CI / runtime closure: no JVM or JARs on either CPU]
```

Sail is an interim engine for unprotected tables. Trino remains until qualified
cutover. Lakekeeper + gateway remain until the own catalog replaces them. Keep
SeaweedFS; alternatives are evaluated separately in
[datopsis/storage-evaluation](https://github.com/datopsis/storage-evaluation).
The davit code move/org timing and engine repo/name are undecided.

Control/catalog and direct object-data paths are separate. Protected tables may
move only after engine enforcement and credential-boundary parity are proven;
team admission is insufficient. Every remote edge retains verified TLS 1.3 and
profile policy; same-namespace loopback is the only plaintext exception. Identity,
Iceberg/Parquet data and retained tests outlive a particular SQL engine.
See [Java-removal roadmap](../JAVA-REMOVAL-ROADMAP.md). Neo4j is outside the
lakehouse topology and needs its own consumer/data-migration decision.

# Java-removal target — conditional future architecture

Rendered companion: [java-removal.svg](java-removal.svg). Keep hand-authored SVG
and this Mermaid source synchronized. No replacement dependency is approved.

```mermaid
flowchart LR
    U[Non-Java clients] -->|hybrid TLS 1.3 + JWT| N[nginx / admission]
    R[Rauthy] -->|JWT / JWKS, profile-driven| N
    N --> E[Qualified Sail or DataFusion service]
    E -->|in-engine row filters / masks / user identity REQUIRED| A[Cedar authz + audit]
    E -->|catalog authorization + constrained STS| C[Catalog gateway]
    C --> L[nginx + Lakekeeper adapter]
    L --> D[(PostgreSQL)]
    A --> D
    L -->|per-issue STS| S[SeaweedFS]
    E -->|short-lived scoped credentials| S
    P[PyIceberg / Connect client-only] --> C
    X[Separate graph migration / retirement gate] -.-> Y[Native graph or PostgreSQL if qualified]
    J[Retire Trino + Java plugins + keytool + Keycloak fallback] -.-> Q[CI / runtime closure: no JVM or JARs on either CPU]
```

Control/catalog and direct object-data paths are separate. Protected tables may
move only after engine enforcement and credential-boundary parity are proven;
team admission is insufficient. Every remote edge retains verified TLS 1.3 and
profile policy; same-namespace loopback is the only plaintext exception. Identity,
Iceberg/Parquet data and retained tests outlive a particular SQL engine.
See [Java-removal roadmap](../JAVA-REMOVAL-ROADMAP.md). Neo4j is outside the
lakehouse topology and needs its own consumer/data-migration decision.

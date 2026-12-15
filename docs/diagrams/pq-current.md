# Current TLS and crypto map — source review 2026-12-14

Rendered companion: [pq-current.svg](pq-current.svg). This is a hand-authored
vector diagram; keep its node text, links and this Mermaid source synchronized.
No runtime KEX was measured. “Classical” means source restricts capability;
“unknown” is neither a passing test nor permission to assume hybrid.

```mermaid
flowchart LR
    U[Users / SQL clients] -->|H01 Java HTTPS, KEX unverified| T[Trino 484 / Temurin 25]
    P[Python / PyIceberg] -->|H15 verified TLS, KEX unknown| C[Catalog gateway: ring]
    U -->|H05 direct TLS: ring| R[Rauthy 0.37.2]
    T -->|H02 REST TLS| C
    T -->|H04 OPA TLS| A[authz serve: ring]
    T -->|H03 S3 TLS| S[SeaweedFS S3]
    T -->|H04 OIDC TLS| R
    C -->|H08 classical groups| N[nginx Lakekeeper proxy]
    N -.->|L01 loopback only| L[Lakekeeper + authz adapter]
    L -->|H09 decision TLS| A
    L -->|H10 SQL TLS, classical server groups| DB[(PostgreSQL 18)]
    A -->|H10 SQL TLS| DB
    R -->|H10 SQL TLS| DB
    L -->|H11 STS / S3 TLS, KEX unknown| S
    SC[Spark Connect client] -->|H12 TLS: ring| G[sail-gateway: ring]
    G -->|H12 classical groups| NS[nginx Sail proxy]
    NS -.->|L01 loopback only| SA[Sail 0.7.3: aws-lc-rs]
    SA -->|H13 catalog TLS| C
    SA -->|H13 S3 TLS, KEX unknown| S
    G -->|H13 group lookup TLS| A
    B[Token broker] -->|H13 OIDC TLS| R
    R -->|H16 private cache TLS; single-node scope| RC[Rauthy cache ports 8100 / 8200]
    S -->|H14 TLS / mTLS, KEX unknown| W[Filer / volume / master]
```

H01–H16 and L01 refer to [PQ-PLAN.md §4](../PQ-PLAN.md#4-hop-by-hop-inventory-and-change-ownership).
The SVG groups related hops for readability; this source lists secondary auth,
DB and Sail paths too. H14 expands to each observed role-to-role direction in the
future runtime inventory. Broker-to-Sail token files are local tmpfs, not TLS.
Required SeaweedFS pin is **4.53**; Phase D overrides use **4.55**. SQL passwords,
SCRAM, JWT validation, mTLS and verified server identity remain required.
SeaweedFS's documented identity residuals remain separate from KEX capability.

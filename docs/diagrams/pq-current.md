# Step 1 TLS and crypto map — implementation 2026-12-15

Rendered companion: [pq-current.svg](pq-current.svg). This is a hand-authored
vector diagram; keep its node text, links and this Mermaid source synchronized.
Runtime gates passed on both native architectures; duration acceptance and full
coverage remain open. Per-connection reports classify
actual selections as hybrid, classical-residual (reason/owner), or unknown. Neither
source capability nor one hybrid connection proves hybrid everywhere.

```mermaid
flowchart LR
    U[Users / SQL clients] -->|H01 hybrid SQL control; Python classical| NT[nginx Trino ingress :8443]
    NT -.->|L01 127.0.0.1:8081; JWT + trusted forwarded headers| T[Trino 484 / Java 25; opt-in Java 27]
    T -->|internal verified TLS 1.3 on 127.0.0.1:8444| T
    P[Python / PyIceberg] -->|H15 REST classical; T2 S3 hybrid; mixed unknown| C[Catalog gateway: classical observed]
    U -->|H05 ordinary clients classical| R[Rauthy 0.38.2]
    T -->|H02 Java25 classical; Java27 hybrid| C
    T -->|H04 OPA classical even Java27| A[authz serve: X25519 observed]
    T -->|H03 Java25 classical; Java27 hybrid| S[SeaweedFS S3]
    T -->|H04 Java27 OIDC hybrid| R
    C -->|H08 shared-loopback attribution unknown| N[nginx Lakekeeper proxy]
    N -.->|L01 loopback only| L[Lakekeeper + authz adapter]
    L -->|H09 X25519; shared origins unknown| A
    L -->|H10 Lakekeeper X25519 residual| DB[(PostgreSQL 18)]
    A -->|H10 SQL TLS| DB
    R -->|H10 Rauthy hybrid observed| DB
    L -->|H11 S3 hybrid observed; STS partial| S
    SC[Spark Connect client] -->|H12 SDK attribution incomplete| G[sail-gateway: measured partial]
    G -->|H12 selected log evidence; client unknown| NS[nginx Sail proxy]
    NS -.->|L01 loopback only| SA[Sail 0.7.3]
    SA -->|H13 catalog hybrid observed| C
    SA -->|H13 S3 hybrid observed| S
    G -->|H13 group lookup TLS| A
    B[Token broker] -->|H13 OIDC TLS| R
    R -->|H16 private cache TLS; single-node scope| RC[Rauthy cache ports 8100 / 8200]
    S -->|H14 hybrid on observed role directions| W[Filer / volume / master]
```

H01–H16 and L01 refer to [PQ-PLAN.md §4](../PQ-PLAN.md#4-hop-by-hop-inventory-and-change-ownership).
The SVG groups related hops for readability; this source lists secondary auth,
DB and Sail paths too. H14 expands to each observed role-to-role direction in the
runtime inventory. Broker-to-Sail token files are local tmpfs, not TLS.
Required SeaweedFS pin is **4.57** on the shared pin; D1–D3 inherit it. SQL passwords,
SCRAM, JWT validation, mTLS and verified server identity remain required.
SeaweedFS's documented identity residuals remain separate from KEX capability.

Trino backend ports 8081 and 8444 bind loopback only. No-bypass checks combine
exact listener inventory with attempts from every other running container. The
nginx 1m body and 30s read limits remain unchanged. Named profile control is not
yet complete for all native Rust/Go/Python client stacks; those gaps stay explicit.

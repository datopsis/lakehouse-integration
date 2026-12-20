# Target hybrid TLS map — Step 1 ingress implemented; full coverage pending

Rendered companion: [pq-target.svg](pq-target.svg). Hand-authored SVG and Mermaid
source express the same boundaries; the SVG groups some secondary paths.

```mermaid
flowchart LR
    U[Users / SQL clients] -->|H01 hybrid TLS 1.3| NT[nginx-ubi Trino ingress]
    NT -.->|L01 127.0.0.1:8081, mandatory JWT + process-forwarded| T[Trino: Java 25 default; Java 27 manual only]
    T -->|internal verified TLS 1.3 on loopback 8444| T
    U -->|H05 hybrid TLS 1.3 with capable client| R[Rauthy; native hybrid observed]
    T -->|H02/03/04 native TLS 1.3; hybrid requires qualified Java client| C[Catalog gateway: selected provider]
    T -->|H03 native S3 TLS| S[SeaweedFS S3]
    T -->|H04 OPA TLS| A[authz: selected provider]
    T -->|H04 Java27 OIDC hybrid observed| R
    C -->|H08 hybrid TLS 1.3| N[nginx Lakekeeper]
    N -.->|L01 loopback only| L[Lakekeeper + adapter]
    L -->|H09 hybrid once client qualified| A
    L -->|H10 TLS 1.3; verify actual client KEX| DB[(PostgreSQL hybrid groups)]
    A -->|H10 hybrid TLS 1.3| DB
    R -->|H10 hybrid observed; named-profile gap remains| DB
    L -->|H11 STS / S3, measure client KEX| S
    SC[Spark Connect client] -->|H12 hybrid TLS 1.3| G[sail-gateway: aws-lc-rs selected]
    G -->|H12 hybrid TLS 1.3| NS[nginx Sail]
    NS -.->|L01 loopback only| SA[Sail]
    SA -->|H13 catalog / S3, verify real KEX| C
    SA -->|H13 S3 TLS| S
    G -->|H13 group TLS| A
    B[Broker] -->|H13 qualified OIDC TLS 1.3| R
    P[Python / PyIceberg] -->|H15 qualified TLS 1.3 clients| C
    R -->|H16 private cache TLS; single-node scope| RC[Rauthy cache ports 8100 / 8200]
    S -->|H14 TLS 1.3 / mTLS, measure each direction| W[Filer / volume / master]
```

Every capable pair prefers X25519MLKEM768; measured classical TLS 1.3 fallback is
separately recorded. TLS 1.2 opt-in is for a separate outside legacy-client policy
only. A proxy does not change an outbound client’s selected group. Rauthy native
OIDC with Java 27 and its PostgreSQL client selected hybrid in this fixture;
ordinary clients and full named-profile agility remain separate work.
Trino ingress gets a proxy now; Java 27 qualification records outbound
operations; internal/multi-node coverage is not established by that run. JWT and certificates remain classical initially.
The implemented ingress uses loopback HTTP8081 with secure-proxy JWT checks;
internal HTTPS8444 also stays loopback-only. All peers must fail to reach both
backend ports. Full target coverage remains pending; inspect measured residuals
and unknown rows rather than treating this target as a deployment attestation.

Owner decision 2026-12-20: no nightly Java 27 or default promotion. Default
Trino catalog, S3 and Rauthy outbound hops remain classical residuals.

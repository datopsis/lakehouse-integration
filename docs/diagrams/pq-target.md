# Target hybrid TLS map — planned, not deployed

Rendered companion: [pq-target.svg](pq-target.svg). Hand-authored SVG and Mermaid
source express the same boundaries; the SVG groups some secondary paths.

```mermaid
flowchart LR
    U[Users / SQL clients] -->|H01 hybrid TLS 1.3| NT[nginx-ubi Trino ingress]
    NT -.->|L01 127.0.0.1 same namespace only| T[Trino: qualify Java 27]
    U -->|H05 hybrid TLS 1.3| NR[nginx Rauthy if native TLS blocked]
    NR -.->|L01 same namespace only| R[Rauthy; native provider still tracked]
    T -->|H02/03/04 native TLS 1.3; hybrid requires qualified Java client| C[Catalog gateway: selected provider]
    T -->|H03 native S3 TLS| S[SeaweedFS S3]
    T -->|H04 OPA TLS| A[authz: selected provider]
    T -->|H04 OIDC TLS| NR
    C -->|H08 hybrid TLS 1.3| N[nginx Lakekeeper]
    N -.->|L01 loopback only| L[Lakekeeper + adapter]
    L -->|H09 hybrid once client qualified| A
    L -->|H10 TLS 1.3; verify actual client KEX| DB[(PostgreSQL hybrid groups)]
    A -->|H10 hybrid TLS 1.3| DB
    R -->|H10 TLS 1.3, ring client residual until resolved| DB
    L -->|H11 STS / S3, measure client KEX| S
    SC[Spark Connect client] -->|H12 hybrid TLS 1.3| G[sail-gateway: aws-lc-rs selected]
    G -->|H12 hybrid TLS 1.3| NS[nginx Sail]
    NS -.->|L01 loopback only| SA[Sail]
    SA -->|H13 catalog / S3, verify real KEX| C
    SA -->|H13 S3 TLS| S
    G -->|H13 group TLS| A
    B[Broker] -->|H13 OIDC TLS 1.3| NR
    P[Python / PyIceberg] -->|H15 qualified TLS 1.3 clients| C
    R -->|H16 private cache TLS; single-node scope| RC[Rauthy cache ports 8100 / 8200]
    S -->|H14 TLS 1.3 / mTLS, measure each direction| W[Filer / volume / master]
```

Every capable pair prefers X25519MLKEM768; measured classical TLS 1.3 fallback is
separately recorded. TLS 1.2 opt-in is for a separate outside legacy-client policy
only. No proxy makes an outbound Java/ring client hybrid. Rauthy proxying is an
immediate mitigation option, not a claim of resolved native/outbound agility.
Trino ingress gets a proxy now; Java 27 qualification covers outbound and internal
traffic until Java is removed. JWT and certificates remain classical initially.
Loopback backend HTTPS stays available if secure JWT proxy handling requires it.

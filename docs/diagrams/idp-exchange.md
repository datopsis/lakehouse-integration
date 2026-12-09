# Manual identity-provider exchange diagnostic

Disposable `idp-exchange` profile only. The default T13 and required Integration
paths retain their existing topology and exchange-disabled configuration.

```mermaid
sequenceDiagram
    participant H as Fixture supervisor
    participant T as Retained Trino 484 JVM
    participant O as TLS observer on private bridge
    participant R as Rauthy 0.37.2
    participant C as Lakekeeper + datopsis-authz
    H->>R: Client API: enable exchange URN, allow lakekeeper resource
    R-->>H: Read back confidential client and 900 s lifetime
    H->>R: Direct authenticated exchange with audience=lakekeeper
    R-->>H: Status, claims or sanitized error
    H->>T: Human JWT and repeated exact-row queries
    T->>O: Original OAuth2 grant, headers and body
    O->>R: Forward unchanged over verified TLS
    R-->>O: Original response
    O-->>T: Original status and body
    Note over O: Record grant/target/scope/status, selected claims, sanitized errors only
    T->>C: Catalog bearer JWT over verified TLS
    C-->>T: Catalog metadata after JWT and live authorization checks
    Note over H,T: Same JVM and catalog session queried past 900 s; renew only human ingress JWT
    H->>O: Stop observer before disposable fixture cleanup
```

All TLS certificates chain to the generated fixture CA. The observer listens on
the private Docker bridge gateway, with an explicit Trino hostname mapping; no
Docker port is published. Host/runner root remains trusted. Source request bodies,
Authorization headers, secrets and bearer tokens are not evidence artifacts.
This added hop changes network outage behavior, so the diagnostic does not
requalify D09 outage recovery. See [requirements and outcomes](../IDP-REQUIREMENTS.md).

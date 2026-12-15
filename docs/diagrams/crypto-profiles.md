# Crypto profile selection and evidence flow — proposed contract

Rendered companion: [crypto-profiles.svg](crypto-profiles.svg). Keep hand-authored
SVG and this Mermaid source synchronized. Field names are proposed, not shipped APIs.

```mermaid
flowchart TD
    P[Versioned named profile + digest] --> V[Validate schema, policy and component capability]
    V -->|unknown / weak / unsupported| F[Fail closed before readiness]
    V -->|supported| R[Render native configs and explicit TLS/JWS/PKI builders]
    R --> N[Native config validation and effective-settings check]
    N -->|mismatch| F
    N --> S[Restart with profile digest; recreate pooled sessions]
    S --> T[Real operations: selected KEX / suite / TLS / JWS / certificate]
    T --> O[Bounded logs and metrics; no secrets]
    T --> C[CBOM: intended + supported + observed per hop and CPU]
    C --> G[Compare profile and native amd64 / arm64 acceptance tests]
    G -->|unexpected fallback / missing evidence| F
    G -->|qualified| Q[Promote explicit profile; retain tested rollback config]
```

`hybrid-pq` is default; `classical-compat` is explicit. Future `cnsa2` selection
fails until its whole path is qualified. Config plus restart can select algorithms
already implemented and qualified in the shipped software. New algorithm code
still needs a reviewed release. Per-issuer JWT allowlists never come from tokens.
See [PQ plan §6](../PQ-PLAN.md#6-profile-architecture-and-operational-contract).

# Post-quantum transition and crypto agility

Owner decision, 2026-12-20: Java 25 remains Trino's default. There are no nightly
Java 27 runs or planned default promotion; the opt-in Java 27 variant remains
available for manual profiles only as the platform moves away from Java query
engines. Trino outbound catalog, S3 and Rauthy hops remain classical residuals
in the default profile. Historical Java 27 qualification evidence below does
not change this policy; it supersedes earlier rollout instructions in this plan.

Status: Step 1 runtime gates passed on native amd64/arm64 in PR B (#40).
Reporting/diagram finalization is under review; required duration exceeds target.
Owner decisions: **2026-12-14**, recorded in [DECISIONS.md](DECISIONS.md).
PR A (#39, merged `8720c32`) updated reviewed image inputs. PR B implements
nginx Trino ingress in the same namespace (HTTP127.0.0.1:8081; internal
HTTPS127.0.0.1:8444), mandatory JWT/secure-proxy checks and no-bypass tests.
[Negotiated evidence](PQ-EVIDENCE.md) records real operation selections and
explicit residuals/unknowns; manual `pq-java27` qualifies outbound Java clients.
Both native operation reports were reviewed; coverage is partial, with measured
classical residuals and unknowns. Java 27 remains manual-only; Java 25 is default.
Step 1 and D4 retain separate existing approval/qualification gates. Historical
source-review tables/anchors below describe the 2026-12-14 review, not current
runtime observations; current source pins are in `images.lock.json`.

## 1. The choice, in plain language

Adopt target **C**: use hybrid post-quantum TLS now wherever both ends support it.
The default named profile is `hybrid-pq`: TLS 1.3, with `X25519MLKEM768` preferred
and approved classical groups available as a compatibility fallback. A hybrid
combines a classical exchange (X25519) with a post-quantum exchange (ML-KEM-768).
The design preserves confidentiality if either part remains secure, assuming the
standard combiner and implementations are sound. Classical fallback is a separate,
classical-only connection; it does **not** have that hybrid protection.

Later offer a separately selectable, strict `cnsa2` profile: ML-KEM-1024,
ML-DSA-87, AES-256 and SHA-384/512, when the entire path and applicable protocol
profiles support them. `X25519MLKEM768` is **not CNSA 2.0**. Neither an algorithm
name nor host FIPS mode establishes a validated cryptographic boundary or NSS
compliance. `SecP384r1MLKEM1024` may be a candidate where the applicable profile
permits it; do not equate that hybrid with certification or preapprove it here.

Crypto agility is mandatory from the first implementation slice. Every algorithm
choice must come from a validated named profile, including TLS groups, cipher
suites, protocol bounds, JWT/JWS signing and accepted algorithms, certificate key
and hash choices, and crypto providers. No component may silently replace a
requested algorithm with its library default. Switching among **already supported
and qualified** algorithms must take configuration plus restart, not a source
edit. Adding an implementation the shipped binary does not contain still needs
a reviewed software update; configuration cannot manufacture cryptography.

TLS 1.3 is the default on every TLS hop. TLS 1.2 requires a separate, documented
opt-in for a named **outside legacy client**. It is never permitted between our
services. Classical fallback under TLS 1.3 does not imply permission for TLS 1.2.

## 2. Why act now, without claiming an emergency break

Key exchange creates the temporary secret used to encrypt a connection.
Certificates prove the server's identity; JWT signatures prove an issuer created
a token. Changing key exchange does not change either kind of signature.
Recorded classical traffic can be kept until an attacker can recover its secrets
(harvest-now-decrypt-later), so long-lived confidentiality is the first priority.
Signature migration must also finish before practical forgery becomes possible;
long-lived signed records and software need their own retention/revalidation plan.

Sources below are summarized, not reproduced. Their scope and dates matter:

- **NSA, “Immediate Actions to Push Toward Post-Quantum,” PP-26-4956,
  2026-12-02:** calls for inventory, TLS 1.3/PQ migration, trust-root and
  certificate preparation, upgrades and mitigation of blocked systems. Its
  [primary PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)
  was inaccessible during this review. This action summary and the reported
  2031-12-31 algorithm deadline are **secondary-source verified only**, using
  [Sulat, 2026-12-03](https://news.sulat.com/2026/12/03/nsa-post-quantum-advisory/).
  Do not turn this plan into a contractual reading of an unread advisory.
- **NSA, CNSA 2.0 FAQ, PP-24-4014, December 2024 v2.1:** the
  [retrieved primary FAQ](https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf)
  says CNSSP 15 requires new NSS acquisitions from **2027-01-01** to be CNSA
  2.0 compliant unless otherwise noted (p. 11). It expects new deployments from
  that date, subject to profiles, and equipment transitions by **2030-12-31**
  (p. 12). The URL contains “09-2026,” but the PDF's internal date is December
  2024; the reported October 2026 v2.2 was not verified. The FAQ lists the strict
  algorithms above, plus LMS/XMSS for specialized software/firmware signing.
  These are NSS rules, not a blanket deadline for every commercial installation.
  Confirm applicable current requirements with the acquiring authority before an
  NSS commitment. This commercial hybrid default cannot satisfy that commitment.
- **ONCD/NSA/CISA joint statement, 2026-12-02:** the
  [primary statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
  assesses recent advances as “not an immediate and widespread threat,” while
  urging prompt infrastructure upgrades. It does not identify a practical break
  of ML-KEM/ML-DSA or say Datopsis has been compromised.
- **Cloudflare, Project Quantum Leap, 2026-12-03:** its
  [published target](https://blog.cloudflare.com/project-quantum-leap/)
  is full PQ coverage, including authentication, by end 2027. Milestones include
  MTC certificate issuance readiness in Q1 and PQ JWT/TLS/SSH support in Q2 2027.
  This is a vendor roadmap, not evidence that our clients or CAs support those
  features, nor a substitute for our own compatibility tests.
- **CIRG, Initial Assessment, 2026-11-30**, and **UK NCSC, 2026-12-01**:
  [CIRG](https://cirg.org/statements/1/) describes an asymptotically faster
  quantum attack on some module-lattice problems whose cost at deployed
  parameters exceeds previous impractical attacks. The
  [NCSC statement](https://www.ncsc.gov.uk/news/ncsc-statement-on-recent-post-quantum-cryptography-research)
  likewise finds no threat to deployed ML-KEM/ML-DSA from this work. The recent
  lattice research **does not break these deployed standards**. It strengthens
  the case for hybrid deployment, algorithm diversity and replacement capability.
  We did not independently reproduce the mathematics or check the Lean proofs.

## 3. Evidence boundary and pinned inputs

“Current” below means source configuration at a specific revision, not an observed
ServerHello. **No negotiated TLS group, runtime build version or deployment was
measured in this review.** The existing TLS suite proves encryption/identity
within its stated coverage, not PQ negotiation. `unknown` is not a pass.

The required baseline and nightly T13 use `images.lock.json`. D1–D3 override only
the entries in `phase-d1.pins.json`, `phase-d2.pins.json` and `phase-d3.pins.json`.
These profiles are not interchangeable production qualifications.

| Repository | Required integration pin | Additional inspected input |
|---|---|---|
| nginx-ubi | `9ef9e822c6b5e508cebef2adff3bb647a206773c` | main `daa579b51917`; lock says nginx 1.30.6 at the pin, OpenSSL 3.5.9 |
| postgresql-lakekeeper-ubi | `1054729c5fa934e2a801a36d81a8b2b264aa8829` | PostgreSQL 18.7, OpenSSL 3.5.9 in lock |
| postgresql-ubi | Not independently pinned by this integration | main `c31b5b8f5387`; sibling entrypoint reviewed |
| lakekeeper-ubi | `fe19d7f9a5e603c7f7457f4a3a56e1af8cd8d2e7` | upstream 0.13.9, commit `a8e013b30e99e5a184486fe166c3ffb3781a7c36` |
| seaweedfs-ubi | `80bba407ba534f9d2e6ec6401c071d827dcf4a03` (**4.53**) | D1–D3 override `a4d465832872ef47e29e58d6bcda54ff751007c8` (**4.55**); main still locks 4.53 |
| trino-ubi | `b7e97fe97e67173e0f9af4d60ea9c51cdf940f13` | Trino 484, Temurin JRE 25.0.5+8; D3 override `dfd221990f0cb5b85a4e940c464cb0b8145d9e21` |
| sail-ubi | `e96e068f926b8fecb3939e953389685ee4780032` | Sail 0.7.3, upstream `ac4690078021cf2a5402dc5c7b38a886f1916c73` |
| rauthy-ubi | `b3351e41a1ff80e562676e4a67010095bf0306c9` | Rauthy 0.37.2, upstream `fe6bcb95192e8a83c29e2b525bf4960933bea3bd` |
| datopsis-authz | `42276dd6ad2b6518960acf96a52d1e4f204f958a` | D2/D3 `e36fc655c221045e1f4a5bda21f3dea7fb692953`; PR #20 head `05a45e2c67de62605cf53aa6bf13625aa824c783` inspected for current debt |

Authz main is a one-file initial tree, not the implementation under review.
References to authz source below use the inspected PR #20 head, **not** a claim
that it has merged or is the required pin. Source and artifact locks establish
inputs, not which library paths a running client actually uses.

Useful immutable source anchors:
[nginx profile](https://github.com/datopsis/nginx-ubi/blob/9ef9e822c6b5e508cebef2adff3bb647a206773c/examples/profiles/lakekeeper/nginx.conf),
[PostgreSQL entrypoint](https://github.com/datopsis/postgresql-lakekeeper-ubi/blob/1054729c5fa934e2a801a36d81a8b2b264aa8829/container/entrypoint.sh),
[Trino lock](https://github.com/datopsis/trino-ubi/blob/b7e97fe97e67173e0f9af4d60ea9c51cdf940f13/artifacts/trino.lock.json),
[SeaweedFS override lock](https://github.com/datopsis/seaweedfs-ubi/blob/a4d465832872ef47e29e58d6bcda54ff751007c8/artifacts/seaweedfs.lock.json),
[authz provider/features](https://github.com/datopsis/datopsis-authz/blob/05a45e2c67de62605cf53aa6bf13625aa824c783/crates/authz-serve/Cargo.toml),
[Rauthy Cargo.toml](https://github.com/sebadob/rauthy/blob/fe6bcb95192e8a83c29e2b525bf4960933bea3bd/Cargo.toml),
[Sail provider](https://github.com/lakehq/sail/blob/ac4690078021cf2a5402dc5c7b38a886f1916c73/crates/sail-cli/src/runner.rs),
[Lakekeeper dependencies](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/Cargo.toml).

## 4. Hop-by-hop inventory and change ownership

![Current crypto map: classical restrictions and unmeasured hops](diagrams/pq-current.svg)

[Editable diagram source and hop legend](diagrams/pq-current.md).
IDs below are the future test/CBOM identifiers. “Classical” is a source-derived
limit, not a measurement of a particular group or cipher. All non-loopback hops
must retain verified identity, service-specific trust and existing mTLS rules.
Owner means the repository maintainer responsible for a reviewed implementation
PR, not a newly appointed person.

| ID and traffic | Source-derived current capability/policy | Required change, exact owning surface, blocker |
|---|---|---|
| H01 users, SQL clients → Trino | Direct Java HTTPS. Baseline JDK 25 JSSE predates JEP 527; pinned Temurin backport status unverified. Classical until proven otherwise. | **trino-ubi + integration:** new nginx Trino profile based on `nginx-ubi/examples/profiles/lakekeeper/nginx.conf`; proxy wiring in `integration/compose.yaml`, `integration/auth_trino.py`, `integration/tls_setup.py` and evaluation fixtures. TLS 1.3/hybrid at ingress, Trino backend loopback only. Preserve JWT and secure-proxy behavior; see §5. |
| H02 Trino → catalog gateway or Lakekeeper proxy | Java REST client → rustls ring gateway (D2/D3) or classical nginx (baseline). Neither path is proven hybrid. | **trino-ubi:** qualify Java 27 in `artifacts/trino.lock.json`, `container/entrypoint.sh` and JVM settings; **authz/nginx** changes below. Ingress proxy alone cannot fix this client. |
| H03 Trino → SeaweedFS S3/STS-facing storage | Java AWS/S3 stack; server Go TLS capability not measured. SigV4 is HMAC-SHA256, separate from TLS. | **trino-ubi + seaweedfs-ubi:** Java 27 client group/protocol configuration and server TLS 1.3; verify actual Iceberg S3 client, not just a probe. |
| H04 Trino → authz OPA and Rauthy discovery/JWKS/token endpoints | Java HTTP clients; ring at authz/Rauthy currently prevents hybrid on those direct server listeners. | **trino-ubi/authz/rauthy-ubi:** configure every outbound HTTP client, upgraded Java plus server provider/proxy changes. Preserve OPA row filters/masks and outage behavior. |
| H05 browsers, machine clients, broker/authz/Lakekeeper → Rauthy | Direct Rauthy TLS; upstream 0.37.2 explicitly selects rustls `ring`, with `tls12`. JWT RS256 is in use in fixtures; published key types do not prove their use. | **rauthy-ubi + integration:** put Rauthy behind nginx as the immediate option if native provider remains blocked; loopback backend only, OIDC issuer/redirect/cookies/JWKS unchanged. Native configurable provider needs upstream Rauthy support. Treat ingress and its outbound PostgreSQL TLS separately. |
| H06 clients, gateways, adapter → authz `serve` (OPA, decisions, group checks, clock) | rustls 0.23.46/ring at inspected head. | **datopsis-authz:** `crates/authz-serve/src/main.rs` provider installation and all server/client builders; profile-driven aws-lc-rs, TLS 1.3, scoped trust. Library feature presence alone is insufficient. |
| H07 Trino/PyIceberg/Sail → catalog gateway | Dedicated client certificate gate for enforcing connector; catalog role uses rustls/ring. | **datopsis-authz:** `crates/authz-serve/src/catalog/mod.rs` and gateway role builders (locate all builders before edits); groups/provider/protocol from profile. Preserve client-CA isolation and route/credential controls. |
| H08 catalog gateway → nginx Lakekeeper proxy → Lakekeeper | Outer nginx lists only `X25519:secp256r1`, TLS 1.2/1.3; final backend is loopback plaintext. | **nginx-ubi:** `examples/profiles/{lakekeeper,mutual-tls}/nginx.conf`, group and protocol policy. **integration:** `integration/phase_d2.py`, `phase_d3.py`, `compose.yaml` bind profile and assert backend isolation. No plaintext bridge-network backend. |
| H09 Lakekeeper adapter → authz and PostgreSQL | Adapter outbound reqwest/rustls; authz-flavored Lakekeeper installs ring in `crates/lakekeeper-bin-datopsis/src/main.rs`. sqlx provider/feature resolution must be checked separately. | **datopsis-authz:** that provider install, `src/tls.rs`, `crates/lakekeeper-authz/src/lib.rs` outbound client, workspace and crate Cargo features. A global provider does not automatically override every AWS/sqlx client. |
| H10 Lakekeeper serve/migrate → PostgreSQL; authz → relationship/audit PostgreSQL; Rauthy → its PostgreSQL | PostgreSQL 18 default `ssl_groups=X25519:prime256v1`; sibling entrypoints force TLS minimum 1.2, maximum 1.3. `verify-full` and passwords/SCRAM already required. Client stacks differ. | **both PostgreSQL image repos:** `container/entrypoint.sh` profile inputs → `ssl_groups`, `ssl_min_protocol_version=TLSv1.3`, `ssl_max_protocol_version=TLSv1.3`; locks verify OpenSSL. **client owners:** sqlx/reqwest/Rauthy provider selection. Rauthy ring remains a client-side blocker even behind nginx. |
| H11 Lakekeeper → SeaweedFS STS and S3 | Upstream Cargo uses modern AWS HTTPS client and rustls/sqlx features. Exact effective providers/groups for stock binary versus authz build not established. | **lakekeeper-ubi/datopsis-authz:** qualify the actual STS and S3 clients independently; source upgrade/configuration upstream if no supported profile hook. **seaweedfs-ubi:** enforce TLS 1.3 on relevant HTTP listeners. Do not infer OpenSSL use from installed RPMs. |
| H12 Spark Connect client → sail-gateway → nginx Sail proxy → Sail | Gateway ring; nginx classical group list. nginx → Sail is plaintext on loopback. Sail 0.7.3 installs aws-lc-rs, but that does not protect earlier segments. | **authz:** `crates/authz-serve/src/gateway.rs` server and backend client. **nginx-ubi:** `examples/profiles/sail/nginx.conf`, TLS 1.3/hybrid with ALPN h2. **integration:** `integration/auth_sail.py`, `auth_sail_client.py` and Sail fixtures; retain slow-reader reattachment tests. |
| H13 Sail → catalog, S3; broker → Rauthy; gateway → group service | Sail's aws-lc-rs suggests hybrid capability, but each outbound library may build its own client. Broker/gateway have ring and RS256 validation debt. | **sail-ubi + authz:** Sail upstream client configuration and `crates/authz-serve/src/broker/mod.rs`, `gateway.rs`; record each direction separately. Test token refresh and tmpfs delivery without logging tokens. |
| H14 SeaweedFS S3 ↔ filer ↔ volume/master and other role RPC/HTTPS paths | Go TLS. Examined 4.55 `weed/security/tls.go` has no curve override; Go 1.24+ supports hybrid defaults. 4.55 `go.mod` says 1.26.6, **not evidence of the shipped compiler**. Exact Go 1.26.10 claim and whole-tree absence of overrides unverified. Harness permits TLS 1.2/1.3. | **seaweedfs-ubi:** `examples` security profile and tests; **integration:** `integration/tls_setup.py` generated `tls.min_version/max_version`; upstream TLS groups/cipher configuration may be needed. Enumerate each actual direction from listener inventory; retain documented identity residuals and canaries. |
| H15 Python/PyIceberg/Arrow/botocore/fsspec → catalog/S3; provisioning/admin → database | Client OpenSSL is runner/environment dependent, not pinned to 3.5 by this repo. PySpark gRPC can use a different TLS library. No current group evidence. | **integration:** `integration/tls_clients.py`, `tls_checks.py`, `pki.py`, `probe.py`, hashed client requirements and test environment inventory. Identify each library/build before claiming hybrid support. Use PostgreSQL-aware TLS probing, not raw HTTPS. |
| H16 Rauthy private cache/cluster TLS | `rauthy-ubi/docs/CONFIGURATION.md` and `container/production.toml` expose private TLS ports 8100/8200; the supported increment is single-node. Native Rauthy ring remains classical; distributed behavior is unqualified. | **rauthy-ubi/upstream:** inventory both cache client/server transports, profile-driven TLS 1.3/provider controls and exact peer identity. Keep private listeners private; qualify any multi-instance production design separately. An HTTP nginx proxy does not automatically protect this transport. |
| L01 local backend and provisioning exceptions | nginx → Lakekeeper/Sail on 127.0.0.1 in shared namespace; container-local PostgreSQL Unix socket. No TLS negotiation. | Preserve Phase A decision A1. Add nginx → Trino only under the same boundary; optional Rauthy proxy follows it too. Test unreachable from other containers, exact listener inventory and post-recreation isolation. |

NGINX's pinned TLS 1.2 cipher list includes `ECDHE-RSA-AES128-GCM-SHA256` as well
as AES-256. TLS 1.3 cipher suites are a different configuration surface; changing
`ssl_ciphers` alone does not configure them. PostgreSQL's TLS 1.2 cipher setting
also does not control TLS 1.3 suites. TLS 1.3 implementations commonly allow
`TLS_AES_128_GCM_SHA256` and ChaCha20; their actual availability/selection must be
inventoried. `hybrid-pq` may allow these approved commercial suites; `cnsa2` cannot
silently inherit them.

Technical references, accessed 2026-12-14:
[NGINX TLS directives/negotiated variables](https://nginx.org/en/docs/http/ngx_http_ssl_module.html),
[PostgreSQL 18 SSL settings](https://www.postgresql.org/docs/18/runtime-config-connection.html#RUNTIME-CONFIG-CONNECTION-SSL),
[OpenSSL 3.5 migration and PQ support](https://docs.openssl.org/3.5/man7/ossl-guide-migration/),
[Go 1.24 TLS changes](https://go.dev/doc/go1.24),
[rustls PQ provider notes](https://github.com/rustls/rustls/blob/main/rustls-post-quantum/README.md).
These living references explain mechanisms; they do not override pinned-source
or runtime evidence. Rustls versions/features affect preference ordering: set the
profile's group order explicitly rather than assuming aws-lc-rs always prefers PQ.

## 5. Why nginx goes in front of Trino now

![Target hybrid map with Trino ingress termination and outbound blockers](diagrams/pq-target.svg)

[Editable source](diagrams/pq-target.md).

Trino currently terminates HTTPS in Java. The JDK 25 baseline did not implement
JEP 527 hybrid TLS groups, although it had standalone PQ primitives. Adding
ML-KEM as a Java API is not the same as implementing a TLS named group. nginx-ubi
already locks OpenSSL 3.5.9, which has the hybrid mechanism; its current explicit
curve list disables it. The proxy lets us configure and observe hybrid ingress
without waiting for Trino's Java compatibility qualification.

The network path becomes client → verified TLS 1.3/hybrid → nginx-ubi →
**127.0.0.1 only in Trino's network namespace** → Trino. This uses Phase A's
2026-11-12 loopback-only exception, not permission for plaintext between pods or
containers with separate namespaces. Trino must not expose its backend listener
to the bridge or host. The sidecar shares the namespace, not blanket access to
Trino secrets. Retain per-service mounts, non-root/read-only execution and no
published test listeners.

The proxy forwards bearer tokens for Trino to validate; it does not replace JWT
or OPA authorization. Strip untrusted forwarded headers, generate trusted ones,
and configure Trino's supported secure-proxy handling (`http-server.process-forwarded`
where supported). Qualify whether JWT auth will accept proxy-reported secure
requests over loopback; if it does not, retain verified loopback HTTPS to the
backend. **Never turn off authenticated-profile checks to make a plaintext
backend work.** Verify issuer/audience, redirects, SQL next-page URIs, cancellation,
large/streamed responses, timeouts and body/header limits. Browser login and
machine JWT clients must both retain their original security properties.

**Date correction to the coordinator notes:**
[Oracle's Java team, 2026-09-16](https://inside.java/2026/09/16/jdk27-security-enhancements/)
reports Java 27 released on 2026-09-15. The owner instruction “when it ships” is
therefore an availability condition already met at this review date, not a reason
to wait for a future release. The Java 27 variant is now available for manual qualification only; retain the
proxy until Java removal (owner decision 2026-12-20).
[Oracle's LTS roadmap, August 2026](https://blogs.oracle.com/java/post-quantum-cryptography-in-long-term-support-jdk-releases)
also describes a JDK 25 hybrid backport in October 2026. We have **not** verified
whether pinned **Temurin 25.0.5+8** includes that backport. Consequently the blanket
claim “every JDK 25 cannot negotiate hybrid” is not established. Probe this exact
binary in owning CI; keep the proxy decision and Java 27 qualification regardless.
JEP 527's primary page was inaccessible; release availability is corroborated by
the Java team's release report, not a local execution.

A reverse proxy protects ingress only. Trino-originated REST/S3/OIDC/OPA requests
and coordinator/worker traffic still originate in Java. Manual Java 27 evidence remains separate from the default classical residuals. A temporary egress TLS terminator would
need a separately designed, reviewed loopback-only origin hop, correct destination
identity, mTLS/credential forwarding and streaming behavior; it is **not approved
or assumed implemented by this plan**. Multi-node Trino is not exercised by the
current single-node fixture; internal TLS needs separate qualification before use.

## 6. Profile architecture and operational contract

![Crypto profile selection, validation, startup and runtime evidence](diagrams/crypto-profiles.svg)

[Editable source](diagrams/crypto-profiles.md).

### Profile model

Use one versioned deployment profile document, rendered into component-native
configuration. Proposed names/fields here are an implementation contract, **not
existing CLI/environment APIs**. Resolve a profile to explicit values; do not copy
library defaults into an undocumented runtime fallback. Component adapters may
translate names (`secp256r1` versus `prime256v1`) but must preserve algorithm identity.

| Profile | Key exchange and TLS | Authentication and use |
|---|---|---|
| `classical-compat` | TLS 1.3; explicitly selected classical groups such as X25519/P-256 | Existing approved RS256/RSA-3072/SHA-256 baseline; explicit migration/rollback profile, never a hidden fallback to TLS 1.2 |
| `hybrid-pq` **default** | TLS 1.3; prefer X25519MLKEM768, then X25519 and P-256 | Classical certificates/JWS initially, separately inventoried; fallback visible and tested, not counted as PQ |
| `cnsa2` **future, unavailable until qualified** | TLS 1.3; applicable ML-KEM-1024 protocol profile; AES-256 and SHA-384/512 | ML-DSA-87 and applicable trust/signature profile; unsupported selection fails before readiness; no classical downgrade |

Each profile needs: schema/version and digest; ordered TLS groups and suites;
minimum/maximum protocol; explicit provider per process/client; server and client
certificate key type, minimum size, certificate signature/hash and trust roots;
per-issuer JWS signing algorithm and **accepted-algorithm allowlist** per audience
and token purpose; key IDs/rotation policy; expected algorithm per hop; and scoped
compatibility entries. Separate JWT access tokens from clock-health evidence and
other signed control messages. Standardized algorithms keep their specified
internal hashes/combiners (for example ML-DSA); profile selection must never
invent a hash-substituted variant. `cnsa2` must reject unsupported SHA-256-only
protocols rather than globally renaming their hash (see §9).

An outside-client TLS 1.2 exception records client, listener, reason, owner, review
or expiry date, allowed suites and test. Use a distinct listener and explicitly
bound policy. No service-to-service traffic may use it. A classical fallback on
an internal TLS 1.3 hop is allowed by target C, but every such hop must have an
inventory entry with reason, accountable repo, next review and a measured result.
Known upstream blockers can remain visible while other hops advance; they cannot
be reported as full-stack PQ acceptance.

### Configuration surfaces and gaps

- **nginx-ubi:** validated profile renderer supplies `ssl_protocols`,
  `ssl_ecdh_curve`, TLS 1.2 `ssl_ciphers` only on an exception listener, and
  OpenSSL TLS 1.3 `Ciphersuites` via `ssl_conf_command` where supported. Configure
  upstream TLS separately (`proxy_ssl_protocols`/verification or gRPC equivalents).
  Certificate paths and OpenSSL provider configuration belong to the profile.
  `nginx -t` must succeed against the exact linked library before readiness.
- **PostgreSQL image repos:** entrypoint maps the profile to `ssl_groups`,
  protocol bounds, certificate paths and provider policy at startup. Query
  effective `SHOW` settings and library version after restart. libpq clients
  need their own minimum/protocol/group policy; server configuration cannot
  make a ring client hybrid.
- **datopsis-authz:** an explicit resolver constructs all rustls
  `CryptoProvider`, `ClientConfig` and `ServerConfig` values, protocol versions,
  cipher suites, ordered KEX groups and certificate verifiers. Install provider
  once per process before consumers initialize; check errors. Both ring and
  aws-lc-rs may be built in for selectable supported profiles, but ring must be
  refused for a hop requiring hybrid. Audit reqwest, sqlx and AWS SDK builders;
  their backends/features may bypass the global provider. Current Cargo feature
  `_tls-rustls-ring-webpki` is an implementation obstacle, not a config knob.
- **Trino/Java:** select provider, `jdk.tls.namedGroups`, enabled TLS 1.3
  protocols/suites and security properties through validated JVM/component
  configuration. Catalog/JWT/OPA/internal clients can have independent settings;
  use each supported Trino property rather than inventing a universal JVM flag.
  `artifacts/trino.lock.json` changes only through normal dependency review.
- **Rauthy, stock Lakekeeper, Sail, SeaweedFS:** map only supported native
  settings and identify missing knobs as upstream blockers. Rauthy's ring
  feature and some native/Go TLS 1.3 cipher choices cannot be changed by current
  deployment configuration. A Go default/GODEBUG flag is not a complete named
  profile interface. If group/suite/provider selection is unavailable, refuse
  profiles requiring that control and retain an explicit incomplete-agility
  inventory item. No claim of the hard requirement being met until resolved.
- **Test PKI and clients:** parameterize `integration/pki.py`, D2/D3 fixture
  generators and evaluation PKI; select CA/leaf key algorithms, sizes, signature
  hashes and client/server EKUs by profile. Replace hardcoded keytool `-keyalg
  RSA` in owning Trino tests with profile input. Preserve SAN, expiry, wrong-CA,
  hostname and client-CA negative cases for each supported profile.

For the first nginx slice, the desired rendered group list is
`X25519MLKEM768:X25519:secp256r1`; PostgreSQL's corresponding spelling ends in
`prime256v1`. These are **example profile values**, not constants to scatter
through entrypoints and tests. Cipher configuration must be validated against the
actual library/provider, including any FIPS restrictions, not just string syntax.

### Startup validation and observability

Before a listener becomes ready, validate schema, profile name, supported
algorithms, provider availability, certificate/private-key match and key size,
chain signature/hash policy, EKU/SAN, trust boundary and every configured issuer.
Reject unknown keys/names, duplicate or empty allowlists, weak/forbidden algorithms,
contradictory protocol bounds and unavailable profiles. Never fall back to “auto”
or all algorithms on a parse or provider error. Detect generated-config drift by
comparing the resolved digest and native effective settings. Unsupported client
hooks are blockers, not successful startup attestations.

JWT validation must bind trusted issuer, audience, key type/use, configured
algorithm and `kid`. The token header may identify a candidate only within that
allowlist; it cannot expand policy. Continue to reject `none`, RSA/HMAC confusion,
wrong issuer/audience, duplicate/ambiguous fields, expired tokens and mismatched
JWKS metadata. Signing must use a configured key compatible with its configured
algorithm. Key/JWKS rotation retains bounded overlap and revocation behavior.

Emit structured startup records of profile name/version/digest, component and
library/provider versions, enabled algorithms and certificate public metadata.
Emit bounded-cardinality metrics for negotiations by hop, TLS version, group,
suite, signature algorithm and fallback outcome, plus failures and profile
mismatches. Log JWS algorithm/issuer ID and purpose without tokens or claims.
Never emit private keys, STS secrets, TLS session keys or bearer tokens. Alerts
flag unlisted fallback, TLS below 1.3 internally and missing negotiation evidence.

### Switching profiles

1. Inventory both endpoints and select a profile both can implement. Run the
   profile's full positive/negative contract on both native CPUs in existing CI.
2. Distribute versioned config and any new trust/verification keys before
   switching signers. For signatures, use a bounded, explicitly configured dual
   verification window; do not add algorithms from live token headers.
3. Validate configuration offline and at startup; restart receivers/clients in
   the compatibility order demonstrated in staging. Recreate pooled TLS
   connections so old sessions do not masquerade as new negotiations.
4. Verify effective profile digests, actual negotiated groups/suites and JWS
   outcomes from real operations before calling the rollout complete. Restart
   the remaining processes and retire old trust/allowlist entries on schedule.
5. Roll back only to a previously qualified explicit profile/config and keys.
   Config plus restart is the operational change; no emergency silent weakening.
   Never roll a strict `cnsa2` deployment back to commercial algorithms while
   continuing to label it CNSA-compliant.

### CBOM: expected configuration plus observed use

Generate a cryptographic bill of materials alongside existing SBOM/provenance
artifacts, reusing lockfiles, cargo-auditable inventories and CI evidence rather
than adding a scanner or dependency here. Each record includes image/revision,
architecture, library/provider and version/features, operation (KEX, encryption,
hash, signing/verification), algorithm/parameters, certificate key/signature
metadata, profile digest, hop/endpoint direction, trust boundary, source setting,
owner, test evidence/run ID and review date. Store intended, supported and actually
observed algorithms separately; represent unknown and classical fallback explicitly.
Include storage encryption, backups, artifacts, identity and clock JWS, not just
TLS. Never store secrets. Reconcile on every pin/profile change, diff against the
previous CBOM, and fail when a live hop is missing or violates its profile. New
CBOM tooling needs separate approval; a generated JSON report can reuse existing
harness/report infrastructure.

## 7. Negotiated-algorithm test contract

Extend existing TLS/exposure and authenticated tests, not a second expensive CI
suite. Both native amd64 and arm64 must run identical assertions. Owner CI-first
policy applies: builds, scans, real services and architecture validation run only
in existing GitHub Actions jobs. T13 remains nightly/on demand; D4 implementation
qualification uses its established dispatch mechanism after review.

For every H01–H16 record the **actual client implementation** and server process,
full fresh handshake versus resumption, profile digest, TLS version, selected
KEX group, cipher and certificate/signature algorithms. Repeat after recreation
and relevant crash recovery. A list of offered groups, successful SQL, encrypted
packets or TLS 1.3 alone is not proof of hybrid negotiation.

- nginx: log `$ssl_protocol`, `$ssl_cipher` and **`$ssl_curve`** (selected),
  not just `$ssl_curves` (offered). Correlate with the real request without
  leaking credentials. Treat unknown numeric group IDs or empty fields as
  unverified until explicitly decoded and checked.
- rustls: export negotiated group/protocol/suite through connection APIs for
  actual client and server transports. Instrument wrappers that hide the session;
  do not replace the real operation with an unrelated OpenSSL probe.
- PostgreSQL: use PostgreSQL-aware SSL negotiation (for example `s_client
  -starttls postgres`) with verified identity for an independent capability
  probe, then instrument/correlate the real sqlx/libpq session. `pg_stat_ssl`
  supplies protocol/cipher, **not sufficient KEX-group proof**. Use a bounded
  test-only ServerHello capture or client instrumentation for that missing field.
- Java, Go, SDK/gRPC clients: prefer connection APIs; otherwise capture the
  fresh TLS 1.3 ServerHello's selected `key_share` group in isolated CI. TLS 1.3
  encrypts certificate messages: certificate signature proof needs endpoint
  inspection, not an assumption from an undecrypted packet. No secret/key logs
  in retained artifacts. Match captures to exact endpoints/operations and fail
  ambiguous or absent evidence.

Positive cases: hybrid-capable endpoints select X25519MLKEM768 under `hybrid-pq`;
known classical-only peers take only listed TLS 1.3 fallback; explicit outside
legacy clients take the isolated TLS 1.2 policy; mutual TLS still authenticates
the correct connector. A fallback test is a passing compatibility test, **not a
passing hybrid test**. Strict future `cnsa2` rejects all incompatible peers.

Negative cases: internal TLS 1.2, forbidden suites/groups, unknown profiles,
provider mismatch, weakened certificate/key/hash, wrong/expired chain, missing
client cert, unknown/forbidden JWS algorithm and algorithm confusion all fail
closed. A hybrid-capable pair unexpectedly selecting classical fails the normal
hybrid test even though the profile contains fallback. Do not make runtime
authorization depend on a metric: readiness/policy enforcement must act directly.

## 8. Phased implementation and acceptance criteria

### Step 1 — hybrid KEX, TLS 1.3, Trino proxy, measured evidence

Owners: nginx-ubi, both PostgreSQL repos, integration, trino-ubi; authz and
rauthy-ubi maintainers resolve client/provider blockers in coordinated PRs.

1. Add minimal named-profile selection, validation and configuration rendering
   for nginx/PostgreSQL **in this step**, so today's algorithm changes do not
   introduce fresh hardcoding. Update Lakekeeper, Sail and mTLS nginx profiles
   and every internal protocol minimum; apply the same policy to HTTPS/gRPC.
2. Add Trino nginx ingress and exact loopback/exposure checks. Qualify Java 27
   and native outbound group settings separately, keeping classical residuals
   visible until each client succeeds. Assess Rauthy nginx ingress as the
   immediate mitigation; its outbound ring connections remain tracked.
3. Measure the reviewed SeaweedFS 4.57 baseline and Phase D paths, Sail,
   stock/authz Lakekeeper and every Python/gRPC client. Extend existing reports
   with selected algorithms. Do not silently advance pins or reuse observations
   from one binary for another.
4. Resolve authz provider selection early where needed for Step 1 hop coverage;
   the broad refactor is Step 2, but **the provider cannot be a new hardcoded
   aws-lc-rs substitution**. Build selectable supported providers and explicit
   group/version policies. If this work has not landed, Step 1's full coverage
   remains incomplete, even if its nginx/PG slices are independently useful.

Acceptance: TLS 1.3 everywhere internally; Trino ingress hybrid with no reachable
backend bypass; hybrid on every capable pair, measured by real operation on both
native CPUs; explicit measured residual register for blocked pairs; profile and
negotiation logs/metrics; existing identity/credential/row-mask/canary/provenance
and vulnerability gates unchanged. A partial rollout can be reviewed as partial;
“hybrid everywhere” cannot be declared while a required hop is unknown/classical.
The external TLS 1.2 exception is off unless explicitly configured and tested.

### Step 2 — complete agility refactors

Owners: datopsis-authz, integration/test PKI, all component configuration owners.
Replace hardcoded RS256 policy in `crates/authz-serve/src/gateway.rs`,
`catalog/mod.rs`, `catalog/clock.rs` and `broker/mod.rs` with shared, per-issuer,
per-purpose configured allowlists and configured signing policy. The coordinator's
“six places” are six logical areas/checks, not an exhaustive count of string
occurrences: production validation constructors and tests contain additional
RS256 references. Search all call sites before implementation.

Finish rustls ring → selectable aws-lc-rs/ring support across serve, gateways,
broker, adapter and sqlx; reconcile features/provider initialization with the
selected profile and MSRV/native builds. aws-lc-rs 1.19.0 already appearing in
Cargo.lock does not mean TLS uses it, or that its build/security cost is approved.
Parameterize CA/leaf PKI and keytool fixtures, including RSA-2048 D2/D3/evaluation
keys, and run RSA-3072 and P-384/SHA-384 profiles where supported. Retain all
algorithm-confusion and certificate rejection tests. Populate the CBOM and make
profile switches observable and reproducible.

Acceptance: two qualified supported profiles switch by config plus restart with
no source edits; both CPUs prove changed real negotiated algorithms and signing/
verification outcomes; invalid/weak/unavailable settings fail before readiness;
all crypto consumers are accounted for, including library-created clients. Any
upstream without required control stays an explicitly incomplete agility item.
No unsupported `cnsa2` option may start successfully.

### Step 3 — PQ signatures and certificates when interoperable

Owners: identity/PKI maintainers with Rauthy, rustls, OpenSSL, browsers, PostgreSQL
and SDK upstream dependencies. OpenSSL 3.5 already provides ML-DSA primitives;
that alone does not establish full X.509, TLS signature-scheme and JOSE support
through every verifier. rustls experimental provider features are not production
approval. Review current IETF JOSE/COSE ML-DSA specifications and IANA algorithm
registrations at implementation time; their exact maturity was not verified here.

Spike profile-driven ML-DSA CA/leaf issuance in disposable CI first. Verify chain
validation, handshake authentication, mTLS, PostgreSQL clients, browser trust,
Rauthy key/JWKS publication, every JWS verifier and clock evidence. Measure chain,
JWT/header sizes, fragmentation, latency/CPU, key storage/backup and rotation.
Do not substitute post-quantum TLS KEX for signature coverage.

Acceptance: released supported upstreams implement interoperable identifiers and
verification; positive/negative and rotation tests pass on both CPUs for every
consumer. Staged dual verification has a bounded retirement date. Until then,
report “hybrid confidentiality; classical authentication,” not “fully PQ.”

### Step 4 — optional strict CNSA 2.0 profile

Owner: platform security/deployment maintainers and the applicable acquiring
organization. Resolve exact TLS/PKI/JOSE protocol profiles, required validations,
trust roots and NSS scope first. Use ML-KEM-1024, ML-DSA-87, AES-256,
SHA-384/512 and applicable specialized signing requirements, without classical
fallback. Audit fixed-hash protocols and external trust/artifact roots; a strict
end-to-end claim may remain blocked even after TLS succeeds.

Acceptance: configuration-only selection of a fully supported profile; failed
startup on any missing required control; measured protocol/algorithm use and
negative downgrade tests across all in-scope hops and both CPUs; independent
compliance evidence where required. Commercial `hybrid-pq` remains the default
outside deployments explicitly selecting and qualifying `cnsa2`.

### Dependency watch list

Review on each owning repo's next release/pin PR; record release, revision,
supporting test and next action. Do not post upstream requests without separate
authorization, auto-follow main, relax gates or patch shipped bundles here.

| Watch | What unlocks progress |
|---|---|
| Rauthy | Native configurable TLS provider/groups/protocols and outbound DB clients; interoperable ML-DSA JWS/JWKS support later |
| rustls/aws-lc-rs/sqlx/reqwest/AWS SDK | Selected-provider feature compatibility, PQ preference, all client hooks, released X.509/JWS support and unchanged RustSec/native gates |
| nginx/OpenSSL/UBI | Actual linked OpenSSL/provider capability, TLS 1.3 suite configuration, selected-group telemetry, PQ cert/TLS support and validated-module status |
| PostgreSQL/libpq and drivers | Profile-driven group/version/suite controls on both sides; PQ certificate verification and usable KEX evidence |
| Temurin/Trino | Java 27 artifacts/support, JEP 527/backport evidence for exact builds, all HTTP/SDK/internal paths and unchanged connector gates |
| SeaweedFS/Go | Actual shipped compiler, group policy/config hooks, Go TLS 1.3 suite constraints, per-role identity/hostname fixes and exact wire evidence |
| Sail/Lakekeeper/Python/gRPC | Effective outbound providers, profile hooks, ALPN/streaming and credential refresh compatibility; no inferred PQ from implementation language |
| IETF/CA/browser ecosystem | ML-DSA JOSE identifiers, X.509/TLS interoperability, browser trust and certificate automation before signature rollout |

## 9. Risks, boundaries and unresolved evidence

- Hybrid messages and PQ signatures are larger. Measure handshake CPU, MTU/
  fragmentation, timeouts, proxy/header limits and memory with realistic chains;
  no local benchmark or performance claim is supplied by this PR.
- Fallback preserves compatibility but leaves harvest-now-decrypt-later exposure.
  A process/library may ignore group ordering or reuse old sessions. Measure,
  alert and retain owner/review dates for every classical residual.
- Adding proxies adds operational dependencies and trust/forwarded-header
  boundaries. Test readiness, restart, SQL streaming, auth and no-backend-bypass.
  It does not solve application authorization or Java dependency vulnerabilities.
- **At rest:** symmetric AES-256 is an appropriate PQ-era primitive; this plan
  does not require replacing it with a lattice algorithm. This is not proof
  that every volume, backup or object is AES-256 encrypted. Lakekeeper secret
  encryption, storage encryption, key wrapping, KMS and backups need CBOM entries
  and separate key-management evidence. AES-128 permitted in TLS is noted above;
  absence of other AES-128 use has not been proven. Classical KMS wrapping can
  remain a quantum risk even around AES-256 data encryption.
- SHA-256 hashes and HMAC-SHA256 (SigV4, SCRAM) are not broken by Shor's public-key
  attack. They are not automatically strict SHA-384/512 profile compliance.
  SHA-256 collision resistance differs from AES-256 key strength. Do not rewrite
  SigV4/SCRAM to a made-up SHA-384 variant: require supported protocol evolution
  or explicitly constrain a future strict profile's scope. Keep digest pins and
  password authentication; no weakening of supply-chain checks is authorized.
- Software signatures/CA roots, artifact provenance, SSH, firmware, disk/KMS,
  client endpoints outside the fixture and multi-node Trino are separate inventory
  boundaries, not covered by this hop qualification. Hash pins do not make a
  classical publisher signature PQ-safe. Retained signed records may need renewal.
- Not verified here: PP-26-4956 primary text/current FAQ v2.2; actual Temurin 25
  backports/Java 27 Trino compatibility; shipped SeaweedFS Go compiler; all
  upstream provider feature resolutions and profile knobs; JOSE maturity;
  deployed certificate/JWT selections; any live KEX or full-stack CNSA/FIPS
  qualification. These are implementation acceptance tasks, not waived checks.

Related: [Phase A TLS](TLS-PLAN.md), [Phase D](PHASE-D-PLAN.md),
[Java removal](JAVA-REMOVAL-ROADMAP.md), [documentation index](README.md).

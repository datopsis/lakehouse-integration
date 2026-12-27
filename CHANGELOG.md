# Changelog

## Unreleased

- Repin nginx to `0d09d89`, PostgreSQL to `db66973`, Rauthy to `940a40d`
  (FIDO serial 312 on both architectures), Trino Iceberg-line PR #21 to `49f9253`,
  SeaweedFS 4.59 / Go 1.27.5 to `f1b8151`, Lakekeeper 0.15.3 to `342233b`,
  and authz PR #22 to `f504c78` (matching Lakekeeper 0.15.3 adapter).
  Align evaluation copies and retire superseded D2/D3/D09 authz overrides so all
  profiles use the reviewed main lock. Preserve strict provenance and assertions;
  lakekeeper-authz shipped RustSec remains upstream-only red (quick-xml, SQLite).
  Fresh databases require no production upgrade rehearsal; architecture is unchanged.

- Repin Sail to `152d764` (sail-ubi #8: shipped RustSec gate with upstream-only
  report/badge, SQLite RPM lock refresh). Sail remains 0.7.3; no harness change.
- Repin nginx to `30bc07d`, PostgreSQL to `9c59a86`, Rauthy to `f101a62`
  (FIDO lock remains serial 312), and Sail to `a0ed25a`; align evaluation pin
  copies. Sail remains 0.7.3: only UBI RPM locks and documentation changed,
  with no client/config/build-interface changes or harness adjustment required.
  Keep Trino, SeaweedFS, Lakekeeper and authz pins unchanged.
- Record the 2026-12-20 Sail wait/test/decide and governance decisions, plus the
  2026-12-20/24 target architecture: own DataFusion engine, davit authz name,
  later own Iceberg REST catalog with OpenLineage, SeaweedFS retained and
  separate storage evaluation. Update roadmaps and the Java-removal diagram.

- Fix D09 diagnostic token observer compatibility with nginx generated crypto
  profiles; retain startup checks and all runtime gates. The one post-merge
  dispatch exposed this harness failure; runtime correction remains unverified.

- Record the 2026-12-20 owner acceptance of D09 token brokers, retaining the
  on-demand RED engine-gap evidence and all assertions. Document deferred Trino
  IdP-outage recovery and require automatic recovery in replacement-engine J2
  native tests. Keep Java 25 default and Java 27 manual-only, with classical
  Trino outbound residuals. Merge main with its newer pins and all profiles.

- Pin Rauthy to rauthy-ubi main `7ef295d` (PR #10): FIDO MDS lock serial 310 -> 312
  (nextUpdate 2027-01-01), fully verified; includes the scheduled FIDO tracker fix (PR #9).
  The old pin's lock no longer matches the live feed, so cold builds would fail.

- Adopt coordinator-approved Trino Iceberg line `c6911ea` and guarded opt-in
  loopback ingress: nginx8443 in the same namespace, Trino HTTP127.0.0.1:8081
  and internal HTTPS127.0.0.1:8444, mandatory JWT and trusted forwarded handling.
  The baseline uses a per-run JWT; T13/C1–C8 keep real Rauthy authentication.
- Add exact listener and all-peer backend exposure tests, JWT negatives through
  nginx, and an authenticated hybrid-capable OpenSSL SQL control correlated with
  nginx `$ssl_curve` and runtime profile digest. Keep ingress 1m body / 30s read
  limits unchanged. Trino/proxy recreate together; proxies have separate keys.
- Update current/target/TLS diagrams and PQ plan/status to the implemented shape,
  with reviewed native measurements, residual/unknown coverage and the reported
  required-duration increase. Attribute shared-namespace servers by listener port;
  keep unresolved gateway/Lakekeeper client origins unknown.

- Step 1 evidence plumbing: collect bounded public ServerHello metadata during
  existing positive fixture operations, add per-hop hybrid/classical-residual/
  unknown rows with reason/owner, nginx selected-group corroboration and live
  pg_stat_ssl protocol/cipher records. Unknown coverage is explicit; no runtime
  PQ qualification claimed before both native CI runs. No packet/key retention.
- Add manual-only `pq-java27` authenticated profile using Trino's owner-locked
  Java 27 qualification variant and selected-lock provenance. Required Integration
  and scheduled T13 retain Java 25; Trino ingress awaits its guarded proxy-mode pin.

- Use nginx-ubi's validated generated crypto-profile include in the test-only
  certificate mutation relay. The new image correctly rejects its old direct
  TLS policy override; retain all certificate-negative assertions, fresh-leaf
  checks, upstream verification and resumption refusal unchanged.

- Refresh the coordinator-approved Trino Iceberg-line test pin to `23fc601`,
  merging the upstream packaging fix `ecdaef5` for catalog `${ENV:...}` handling.
  Revert the fixture secret-rendering workaround (`1c5b1ef`); retain Trino's
  documented catalog secret resolver, all assertions and the known Iceberg jar
  HIGH release blockers. Java 25 remains the default.

- Refresh Rauthy to coordinator-approved main `224cbda` (PR #7), with verified
  FIDO MDS serial 310 / nextUpdate 2027-01-01. The prior serial 309 pin failed
  closed on a live-feed SHA-256 mismatch before image builds on both CPUs.
  Keep the existing three-attempt download policy and no mirror.
- Fix the stale evaluation-isolation assertion per DECISIONS.md's 2026-11-28
  Required Integration decision: C1–C8 authz belongs in the required gate;
  the separate OpenFGA evaluation workflow/job/harness remains excluded.

- Apply the standing download policy to evaluation Cedar/scanner acquisition:
  three attempts with backoff only for connection/timeouts, 429 and 5xx; verify
  locked size/SHA-256 on each completed attempt, with mocked-network unit tests.
- Repin nginx `8fb4e87`, PostgreSQL `e99cf9e`, Lakekeeper `9f6f0f6`,
  Rauthy `224cbda` (0.38.2), SeaweedFS `f14386e` (4.57) and test-only
  Trino Iceberg PR #15 `23fc601` (Java 25 default). nginx/PostgreSQL now
  default to TLS 1.3 and the hybrid-pq crypto profile; negotiated groups are
  not yet qualified here. Trino's known Jackson/Guava HIGH gate remains blocking.
- D1–D3 inherit the shared SeaweedFS STS/hostname-verification pin; D3 also
  inherits Trino's client-keystore support. Keep the authz D2/D3 override.
  Empty D1 overrides explicitly mean inheritance, with provenance unchanged.
  Align the evaluation nginx/Rauthy pins too.
- Rauthy CI provisions a fresh PostgreSQL database: no 0.37→0.38 migration is
  exercised or claimed. Existing disposable restart tests remain unchanged;
  deployed upgrades require the image repo's cold-restart/backup procedure.
- SeaweedFS 4.57 includes STS support, signature-coverage tests and opt-in
  gRPC verify_server_host (enabled by the imported role profile). Keep the
  strict S3 trust canary and all runtime assertions for requalification;
  existing evidence from 4.53/4.55 does not qualify 4.57.

- CI: Ubuntu prerequisite installs retry up to three times (`Acquire::Retries=3`) after repeated mirror 503/connection failures; apt still verifies signed repository metadata.
- Repin unmerged Rauthy #3 to `b3351e4`: verified FIDO MDS serial 304 (nextUpdate 2027-01-01); serial 303 at `52c3fec` expired on 2026-12-01, so the pinned build no longer verified.
- Phase D slice D1 (branch-only, on demand): `t13.yml` gains a `profile` input;
  `phase-d1` runs real Lakekeeper STS vending through SeaweedFS with PyIceberg and
  Trino holding no static key (D01-D03, 900 s lifetime and expiry) on both native
  CPUs, with a one-line test-only `seaweedfs-ubi` override in `phase-d1.pins.json`.
  Schedules, required Integration, `images.lock.json` and the static main path are
  unchanged. Inventory and results: `docs/evals/phase-d-d1.md`.


- T13 passes every assertion on native amd64 and arm64 at guarded JWT Trino
  `b7e97fe` (run 46118625205): exact identity/team access, OPA rows and masks,
  old-token grant/group revocation within 1.1 seconds, dependency outages/recovery,
  837 durable audit records, TLS and backend/token isolation. Retain permanent
  sanitized evidence and historical failures; required Integration remains separate.


- Coordinator-approved Trino PR #10 test pin `b7e97fe`: guarded JWT plus
  Iceberg/TLS/OPA, with explicit HTTPS JWKS, issuer, audience and `sub` principal
  configuration in T13. The unmerged image remains red only on the same five
  Iceberg Jackson/Guava CVEs; no release claim or gate bypass.


- Owner timing decision (2026-11-27): move whole-stack T13 unchanged to a separate
  nightly (02:41 UTC) and workflow_dispatch workflow, never pull_request. Retain
  C1–C8 and every original regression/provenance assertion in required Integration.
  Keep the approved Trino pin until the coordinator supplies its JWT-capable update.
- Add one schedule-only T13 tracking issue: update repeated results without
  comments, comment on changes, close on recovery. Manual runs never write issues.
- Cache immutable native Rauthy/authz builds by source/CPU/recipe; independently
  reverify source locks, archive inventory and every provenance label on each hit.
  Runtime fixtures, secrets and decisions are never cached; cold builds stay slow.


- Add T13 as a separate authenticated whole-stack profile plus C1–C8 in both
  native Integration jobs, preserving the no-auth regression profile and aggregate
  name. Use real PKCE/JWT and client credentials, stock OPA rows/masks, team Sail
  gateways, live revocation, dependency failures/recovery and durable audit checks.
  Both native original gates, strict provenance and C1–C8 passed. Whole-stack
  acceptance is BLOCKED: the approved Trino launcher rejects JWT ingress.
  No insecure override, production or storage-isolation claim.
- Pin unmerged authz #9 `ed14cf9`, Rauthy #3 `52c3fec` and Trino #8 `9343071`
  with strict source/lock/CPU provenance for both authz outputs. Retain disclosed
  quick-xml/parquet/thrift/SQLite, SvelteKit/fixable RustSec and Iceberg-jar findings;
  no owning security gate is bypassed. Add owner-verified FIDO cache reuse.
- Update the identity diagram to the T13 fixture as built, with runtime status.


- Pin lakekeeper-ubi to fe19d7f (Lakekeeper 0.13.9 with the 0.13.5-0.13.9 security fixes;
  shipped RustSec findings 38 -> 24).
- Pin postgresql-lakekeeper-ubi to 1054729 (PostgreSQL 18.7). PGDG removed the 18.6 RPMs the
  previous pin (0ff367f) locked, so main could no longer build it.
- Add permanent C1–C8 authorization backend acceptance tests, manual-only on both
  native architectures, separate from required Integration. Use the hardened
  rauthy-ubi 1e114b8 owner build with strict provenance, dedicated OpenFGA
  PostgreSQL and backend network, nginx-ubi 9ef9e82, verified TLS, group sync,
  revocation timing, independent client/human credentials, client denials,
  fail-closed recovery and repeat migrations.
- Keep manual evaluations compatible with Phase A's nginx pin: build the proxy
  once and require its evaluation revision to match `images.lock.json`.
- Add the Phase C evaluation topology and link the acceptance contract from the
  authorization platform plan. Retain actual native C1–C8 passes and sanitized
  evidence on both CPUs; observed revocation is 37.76/29.57 ms. Record the no-group
  token compatibility gap, STS-disabled boundary and upstream OpenFGA scan findings
  without claiming production/security qualification.

- Phase A step 7: run the whole integration test over verified TLS on amd64 and
  arm64. Pins: postgresql-lakekeeper-ubi 0ff367f, lakekeeper-ubi baa196b,
  seaweedfs-ubi 80bba40 (PR #81), trino-ubi 685ff5b, sail-ubi e96e068, and the new
  nginx-ubi 9ef9e82 (one pin for both proxies). Server trust uses a per-run CA,
  subject to the documented SeaweedFS residual risk;
  plaintext remains only on loopback inside the catalog and Sail namespaces and on
  the PostgreSQL local socket. T1–T12, T8, T9, T10 and the encoding canary are
  unchanged in meaning. Sail now has its own S3 identity, so T10 records Sail's
  signing identity from the gateway log; REST observations use only the catalog's
  loopback hop inside its own network namespace.
- Add cross-service TLS checks: exact listener inventories, plaintext refusal on
  every exposed listener, loopback isolation, SeaweedFS mTLS-required checks, key
  isolation, a wrong-CA/wrong-hostname/expired matrix for real clients through a
  verified mutation relay and a PostgreSQL impostor, and exact-outcome canaries for
  a known SeaweedFS limitation, reported upstream. Exposure checks repeat after
  T5 and T8.
- Raise the per-architecture job cap from 30 to 45 minutes for the TLS checks.

- Add docs/DECISIONS.md: dated owner decisions, pending decisions and upstream waits.
  Add docs/AUTHZ-PLATFORM-PLAN.md (Phase C plan and future capabilities) and link both
  from the roadmap.
- Refresh diagram status: Sail behind the TLS proxy qualified (sail-ubi e96e068, with the
  documented slow-reader reset and client reattach policy); Trino TLS merged into the Iceberg
  draft branch (685ff5b); Phase C uses OpenFGA as an interim backend while an own
  Cedar-based authorization service is planned.
- Update the Phase A TLS diagram with the approved 2026-11-12 loopback exception,
  merged nginx-ubi proxy and per-component qualification status; cross-service
  integration step 7 remains unrun and the existing SeaweedFS gap note is unchanged.
- Add the Phase B identity target diagram: chosen Rauthy, Keycloak fallback,
  verified TLS, PostgreSQL storage, human and machine token flows, Sail's external
  token file, and Lakekeeper JWT checks. Mark authorization and STS vending as
  future work, and link the diagram from the architecture and Phase B roadmap.
- Add a separate documentation workflow that tests SVG XML and LF endings,
  renders both diagrams, and uploads PNG review artifacts without changing
  the required Integration check, image pins or existing test code.

- Record the owner's 2026-11-13 Phase B choice: Rauthy, with Keycloak as the tested
  fallback. Plan a hardened `rauthy-ubi` image and Sail's externally supplied
  token-file path, based on the native amd64/arm64 IdP bake-off evidence.
- Make the separate IdP bake-off `workflow_dispatch` only, so its documented
  compatibility failures do not appear on future PRs. Keep required `Integration`
  unchanged.

- Add T11 compaction, snapshot expiry and orphan removal through Trino/Lakekeeper,
  with exact three-client rows and physical S3 inventory/manifest assertions.
  Preserve default retention negative checks; lower minimums only in the disposable
  maintenance test catalog. Include the maintained table in T5 and every T8 recovery.
- Add T12 Trino schema evolution with exact three-client schemas and old/new rows,
  including nested field addition and integer widening. Query six historical
  snapshots by ID/timestamp after all changes, with fresh PyIceberg snapshot scans
  and mandatory Sail queries; unknown Sail errors and incorrect rows/schema fail.

- Enforce LF line endings: `.gitattributes` normalizes text to LF, a local
  pre-commit hook and CI reject any committed CRLF.
- Add a polished SVG of the Phase A target TLS architecture (services, verified and
  mutual TLS links, nginx-ubi proxies, per-run CA, open gaps), linked from
  ARCHITECTURE.md and TLS-PLAN.md.

- Document how each engine gets S3 access, with a sequence diagram of Sail 0.7.3's
  vended-credentials request and static-key fallback, and the caveat that bucket-wide
  static keys bypass future catalog permissions. Add the prerequisite decision to the
  OpenID/authorization roadmap item.

- Run the full integration gate natively on amd64 and arm64 in parallel, using
  identical source pins, architecture-correct artifact locks and strict image
  provenance. Keep all T1–T10/crash/canary assertions mandatory on both.
- Preserve the required `Integration` check as a fail-closed aggregate, separate
  architecture artifacts, and weekly issue reporting for either architecture.
- Supersede the amd64-only scope by the owner's 2026-11-11 decision; no emulation.

- Add the pinned Sail image, its owner build and strict two-lock provenance check.
- Add isolated Sail service, static AWS secret file and Spark client environment.
- Add T10 exact cross-engine reads and copy-on-write mutations, credential-path
  evidence, plus Sail recreation and secret/hardening assertions.
- Qualify Sail 0.7.3 using static AWS credentials despite its vending header:
  keyless Lakekeeper signing properties, direct S3 signing, no signer requests;
  exact cross-engine reads and mutations pass. Record Actions evidence in
  `docs/SAIL-EVIDENCE.md`.
- Add T8 container-SIGKILL durability tests: kill all eight services after successful
  INSERTs, then kill PostgreSQL, Lakekeeper, SeaweedFS volume and filer during writes.
  Journal acknowledgements and ambiguous outcomes; require exact atomic batches,
  snapshots, fresh independent reads, successful recovery writes and recovery times.
- Keep power loss, fsync/disk-cache qualification and host loss explicitly unproven.
- Investigate remote-signing restart failures: identify a PyIceberg/Fsspec signer
  callback race that sends unsigned S3 requests, also reproducible before restart.
- Add mandatory T9 with full recreation, deterministic concurrent initialization,
  exact unsigned HEAD 403 / GET AccessDenied canary, exact-row recovery controls,
  and a visible notice on upstream success. Preserve the static main path.
- Add an unfiled upstream draft, hypothesis evidence, redacted signer/S3 traces,
  SeaweedFS auth diagnostics, and hash-locked remote-signing client dependencies.

- Add the amd64 Phase 3 cross-repository integration gate: exact SQL/interop,
  storage locations, recreation persistence, negative auth tests, and hardening.
- Require strict revision/artifact-lock image provenance with no exceptions.
  All five current pins pass; missing or mismatched labels remain blocking.
- Adopt the Trino encoding workaround with a mandatory default-encoding canary.
- Separate service secrets, narrow S3 actions, and hash-lock all Python dependencies.
- Add PR/weekly/manual CI, sanitized failure artifacts, a schedule-only failure
  issue, and read-only upstream commit reporting.

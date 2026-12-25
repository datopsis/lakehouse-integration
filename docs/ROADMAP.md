# Roadmap

Sail 0.7.3 is qualified as the second query engine alongside Trino, with PyIceberg
as an independent client: [T10, restart and credential evidence](SAIL-EVIDENCE.md).
The six current image pins require strict provenance on both native architectures;
[TLS evidence](TLS-PLAN.md#step-7-evidence) records qualification. Future pin changes
still require review and exact labels, with no allowances.

Every owner decision, and every decision still pending, is recorded in
[DECISIONS.md](DECISIONS.md). Check it before starting new work.

- [x] Establish the permanent [C1–C8 backend acceptance suite](AUTHZ-EVALUATION.md)
  on both native architectures: hardened Rauthy, isolated OpenFGA/PostgreSQL, verified
  TLS and exact grant/deny/revoke/operations assertions. All eight cases passed on
  amd64 and arm64; observed revocation was 37.76/29.57 ms. This evaluation leaves
  main integration authentication and the Phase D static-key gap unchanged.
  OpenFGA stays evaluation-only; no production `openfga-ubi` is planned.
- [ ] Phase C: OpenFGA as the interim backend (decided 2026-11-13); then the own
  authorization platform in [AUTHZ-PLATFORM-PLAN.md](AUTHZ-PLATFORM-PLAN.md): spikes S1–S4,
  an MVP, Phase D integration, then the catalogued future capabilities. Update the
  diagrams with each feature.
- [x] T11 table maintenance: compaction, snapshot expiry with physical S3 deletion,
  orphan removal with manifest protection, exact three-client reads, default
  retention refusals, and persistence after T5/T8 on both native architectures.
- [ ] Interrupt maintenance mid-operation; current T8 preserves completed maintenance.
- [x] T12 schema evolution and historical snapshots: exact schemas, field identity,
  old/new rows and time travel across add/rename/drop/widen/nested-add; mandatory
  three-client assertions and exact-outcome Sail canaries where needed.
- [x] Phase A TLS between all services (integration step 7): REST, S3, PostgreSQL,
  SeaweedFS HTTPS/gRPC mTLS, Trino, and Sail and Lakekeeper behind nginx-ubi, with
  per-run CA, cross-service negative tests and listener inventories on both native
  architectures. See [ARCHITECTURE.md](ARCHITECTURE.md#phase-a-tls-as-built).
- [ ] Remove the interim SeaweedFS S3 outbound trust (a known SeaweedFS limitation,
  reported upstream) once a reviewed upstream fix lands; the exact-outcome canaries
  announce the change.
- [ ] TLS lifecycle beyond the test: rotation, revocation and production PKI.
- [x] T13 / MVP slice 4b: whole-stack assertions run **nightly + on demand**,
  never pull_request (owner 2026-11-27), on both native architectures. All whole-stack assertions passed natively
  at JWT-capable Trino `b7e97fe` in run 46118625205. See [T13 evidence and limits](T13.md). T1–T12, crash,
  TLS and canaries remain mandatory in their original no-auth profile; C1–C8
  and strict provenance stay in required Integration.
- [ ] Phase B: integrate the merged hardened `rauthy-ubi` image (`1e114b8`) and
  qualify OpenID login on both native architectures in the main path. Owner chose Rauthy on 2026-11-13, with Keycloak as the
  tested fallback; see the [IdP bake-off decision and evidence](IDP-BAKEOFF.md).
  Sail 0.7.3 needs an externally supplied token-file path with token lifecycle
  management; it has no native client-credentials grant provider.
  The [Phase B identity diagram](diagrams/lakehouse-identity-architecture.svg) shows
  human PKCE login, machine tokens, Sail's external token file, and Lakekeeper JWT
  validation over verified TLS, with PostgreSQL as Rauthy's target storage.
  Groups are carried for future authorization; Phase C (interim OpenFGA, then the planned Cedar service) and Phase D (SeaweedFS STS credential vending) are marked not built.
- [ ] Phase D: [catalog-controlled data access plan](PHASE-D-PLAN.md), owner-approved
  GO on 2026-11-29: D1 → D2 → D3 → D4, owner check-in after each. Revised base:
  SeaweedFS 4.55 via draft #88; re-qualify #80 STS on it using branch-only pins
  (combined SHA to follow). 4.53 evidence does not carry over; #88 cannot merge
  with fixable Thrift. Main cutover needs the merged, re-qualified STS revision.
  Accept 900 s sessions / refresh at 600 s / approximately 910 s revocation window;
  new fine-grained rules go pending → draining → effective with visible status.
  Sail 0.7.3 is tested in D3 and expected BLOCKED. Upstream #3210 merged
  after v0.8.0: wait for a release containing it, upgrade sail-ubi, then run the
  protected-table tests. Post the follow-up draft only if testing finds a real gap;
  no interim long-lived per-team keys. Sail remains limited to unprotected tables.
- [ ] Granular STS revocation (future investigation, owner 2026-11-29): the owner
  accepted global STS signing-key rotation + restart as the emergency stop for now,
  but wants a more granular approach investigated: revoking a single session,
  principal or table credential without disrupting everyone. Candidates to evaluate:
  upstream SeaweedFS per-session/denylist revocation support (ask upstream only with
  owner OK), a session-epoch or role-version check on the storage path, or shorter
  qualified session lifetimes. **Not scheduled; does not block Phase D.**
- OpenID login for Lakekeeper **with authorization**, plus authenticated Trino access.
  Prerequisite decision: while engines hold bucket-wide static S3 keys, catalog
  permissions do not protect data (see "How each engine gets S3 access" in
  [ARCHITECTURE.md](ARCHITECTURE.md)). Decided 2026-11-11: the catalog grants
  per-table S3 access by credential vending through SeaweedFS STS (being qualified
  in seaweedfs-ubi). Remote signing does not isolate tables on SeaweedFS (per
  Lakekeeper's docs), so it stays off for table isolation. Then remove the engines'
  static keys.
- Review a sail-ubi bump to the first release containing configurable delegation
  (`0c8333a349e5438e4b37fe984b9e3a45befc7bff`) and explicitly omit vending.
  Current 0.7.3 works with static credentials despite requesting vending. Do not
  assume an unreleased version number or change the static main path. Configurable
  delegation does not implement credential use; see the Phase D plan for research
  and the 2026-12-20 wait/test/decide sequence in [DECISIONS.md](DECISIONS.md).
- [x] ARM64 images and execution for this integration test, alongside qualified
  amd64: native parallel runners, identical mandatory assertions and strict
  per-architecture provenance. Owner authorized 2026-11-11; no emulated green claims.
- Remote-signing restart investigation resolved as a PyIceberg/Fsspec concurrent
  signer-registration bug: T9 deterministically exposes the unsigned-request gap
  after full recreation and verifies exact-row recovery. Review an upstream fix
  when the canary announces signed success; retain the canary until then. See the
  [unfiled draft report](known-issues/remote-signing.md). Remote signing stays OFF
  the static-credential main path; fresh-client success is not a concurrency fix.
- [x] Crash durability — container-kill scope: T8 kills all services after acknowledged
  writes and individually kills PostgreSQL, Lakekeeper, the volume server, and filer
  during INSERTs. Exact acknowledged rows, atomic in-flight outcomes, snapshots,
  independent fresh reads, new writes, and per-component recovery time are required.
- [ ] Power-loss durability: container SIGKILL leaves the host page cache alive;
  qualify fsync and disk-cache behavior with real power-loss testing.
- [ ] Host-loss durability, restart-order permutations, backup/restore, replication,
  and encryption-key recovery. T8 is single-host evidence only.
- Trino upstream-fix follow-up: keep draft PR #2's vulnerability gate blocking
  release until upstream jar fixes are available and the owning repo qualifies them.
  Replace the deliberate pre-release test pin only after review; make no security claim.
- Drop parquet.writer.delta-length-byte-array-encoding-enabled=false after the
  default-encoding canary passes, its exact mutation rows are independently verified,
  and the upstream fix is reviewed. Canary success must remain visible in CI.
- Qualify the documented Podman API runtime path in CI, including hardening and
  bridge routing; Docker is the current runtime evidence path.

## Target architecture (owner decisions)

Owner decisions of 2026-12-20/24: self-hosted first, designed to run later as a
managed service. The end-state query engine is our own Rust service on Apache
DataFusion with authorization built in; Trino is removed after cutover. Sail
remains an interim engine for unprotected tables. Governed reads stay Trino-only
until another engine enforces tags, row filters and masks.

**davit** is the new name of datopsis-authz; code move/org timing is undecided.
The engine gets its own repo/name later. Our own Iceberg REST catalog will later
replace Lakekeeper and include OpenLineage features; use Lakekeeper + gateway
until then. Keep SeaweedFS. Deep-dive storage evaluation (RustFS, Garage, others,
or building our own) belongs in the new public
[datopsis/storage-evaluation](https://github.com/datopsis/storage-evaluation) repo.

See the dated [owner decisions](DECISIONS.md),
[Java-removal roadmap](JAVA-REMOVAL-ROADMAP.md) and
[target diagram](diagrams/java-removal.md). These decisions set the direction;
implementation and cutover remain subject to the existing qualification gates.

## Owner-directed PQ and Java work (2026-12-14)

[Post-quantum migration and crypto agility](PQ-PLAN.md): target C, hybrid TLS
now where supported, TLS 1.3 defaults, named configuration profiles, Trino nginx
ingress and real negotiated-algorithm evidence. PR A #39 merged; PR B #40
implements guarded Trino loopback ingress, all-peer no-bypass checks, selected-group
reports and non-required Java 27 outbound qualification. Required Integration, T13, Java 27 and D2 passed on both native architectures.
Reviewed reports show hybrid and classical selections plus explicit unknowns.
Required warm duration grew to 29m34s amd64 / 28m13s arm64 against ~26–27min;
this remains an open acceptance issue, not a satisfied duration gate. Full PQ
coverage is not claimed; existing Phase D approvals and blocked Sail vending remain.

[Complete Java removal](JAVA-REMOVAL-ROADMAP.md): inventory runtime and tooling
across all reviewed repositories, qualify replacements, then retire Java only
when required security, data and client capabilities have proven equivalents
or explicit owner-approved retirement decisions. No new dependency approved.

# Phase D plan: catalog-controlled data access

Status: **owner approved — GO D1 → D2 → D3 → D4**, 2026-11-29, with an owner
check-in after each slice, as in
[the authorization MVP](AUTHZ-PLATFORM-PLAN.md). Section 9 records all nine decisions.
This PR changes documentation only: no workflows, source pins or runtime defaults.

## 1. Gap, scope and release gates

Today Trino, Sail and PyIceberg hold bucket-wide static SeaweedFS S3 keys.
Catalog/Cedar decisions, Trino OPA and the per-team Sail gateway protect named
operations but cannot prevent those keys from reading another table's objects.
[Current credential paths](ARCHITECTURE.md#how-each-engine-gets-s3-access) and
[T13's boundary](T13.md) remain the as-built reference.

The decided target (2026-11-11) is Lakekeeper vending short-lived, table-scoped
credentials through SeaweedFS STS `AssumeRole` with session policies. Lakekeeper
limits both location and operations. **Remote signing stays off for table
isolation**; Lakekeeper documents it as unsafe on SeaweedFS. This plan covers STS
vending only. The revised Phase D base is **SeaweedFS 4.55**, superseding 4.53.

Gates, in order:

1. Owner GO is recorded in section 9: D1 → D2 → D3 → D4, with a check-in after each.
2. D1–D3 use **branch-only** immutable #88-based commits and STS PR #80
   re-qualified on top of 4.55; the combined STS SHA is **to follow**. Record full
   reviewed SHAs before testing; never auto-follow a branch. The old 4.53 SHA is
   historical evidence only, not a qualification pin for these slices. This
   follows the unmerged Trino test-pin pattern, not release authorization.
3. **No vending switch on main until the STS revision merges and is re-qualified
   on 4.55**, with all owning image security/provenance gates and both native
   integration gates passing. A different merged SHA needs new qualification.
   Draft seaweedfs-ubi #88 cannot merge while its fixable Thrift finding remains.
4. Each engine must prove real use, refresh and expiry of vended credentials with
   no static fallback. A failed engine blocks its cutover; never restore a broad
   key to make a vending profile pass.
5. Main-path cutover removes engine static keys from storage configuration as well
   as containers. Until then the current static profile remains explicitly a
   test baseline, without claiming Phase D isolation.

[SeaweedFS #88](https://github.com/datopsis/seaweedfs-ubi/pull/88) is the draft
4.55 upgrade. It cannot merge yet: Go module `github.com/apache/thrift` v0.24.0
has a fixable finding. Upstream master already has v0.25.0; the next release is
expected to clear it, but actual release and native security evidence are gates,
not an assumed waiver.

SeaweedFS 4.55 changes STS/IAM policy and condition evaluation in upstream
[#12665](https://github.com/seaweedfs/seaweedfs/pull/12665),
[#12762](https://github.com/seaweedfs/seaweedfs/pull/12762),
[#12895](https://github.com/seaweedfs/seaweedfs/pull/12895) and
[#12699](https://github.com/seaweedfs/seaweedfs/pull/12699).
**4.53 evidence does not carry over.**
[STS PR #80](https://github.com/datopsis/seaweedfs-ubi/pull/80) must be re-qualified
on top of 4.55. Its historical
[4.53 native run](https://github.com/datopsis/seaweedfs-ubi/actions/runs/43069716059)
and [profile/limits](https://github.com/datopsis/seaweedfs-ubi/blob/83fed229d23ccf583ecf1b04818f64c1a86023a4/docs/STS.md)
are test-design references only. Re-run cross-table, read-only, expiry,
tampered-policy, TLS-only STS and rotation assertions on both native CPUs, and
re-check lifetime limits, policy size/shape and operation semantics in D1. Neither
that historical run nor a new storage-only pass proves Lakekeeper or engine use.

## 2. Current and target paths

| Path | Current | Target |
| --- | --- | --- |
| Catalog access | Authenticated T13 plus a separate no-auth regression fixture | Authenticated, authorized catalog for the secure data path; no public no-auth route |
| Storage authorization | Engine static key reaches the warehouse bucket | Catalog allow plus direct-access eligibility determines a table/operation-scoped STS session |
| Data transfer | Engine directly reads/writes SeaweedFS | Same direct transfer, using access key, secret **and session token**, through verified TLS |
| Protected rows/columns/tags | Only enforcing engines can apply rules | Direct clients receive no credential; isolated enforcing Trino connector is the trusted exception |
| Revocation | Fresh policy decisions near 1 s observed in T13 | Fresh decisions retain their bound; already-issued STS access has a separate expiry window |

![Phase D target and trust boundaries](diagrams/lakehouse-phase-d-target.svg)

The diagram is a **target**, not an as-built claim. All network arrows inherit
Phase A server-verified TLS, PostgreSQL verify-full and SeaweedFS role mTLS.
Only existing namespace-local loopback/Unix-socket exceptions remain; tokens and
STS credentials never cross a plaintext network. Keep CA, wrong-hostname,
wrong-CA, expiry and listener-negative assertions for the new STS hop too.

For each load/credential refresh, Lakekeeper authenticates the caller and asks
the adapter/`datopsis-authz` for an auditable decision using the canonical table
UUID, current location, requested operations and verified client identity. It
must check both ordinary table permission and direct-storage eligibility before
issuing any credential. Lakekeeper calls STS with its private vendor identity and
returns only scoped temporary material to the eligible client. Storage enforces
the resulting location/action scope independently of subsequent catalog calls.

Use Lakekeeper's table-location policy generation, not a caller-supplied prefix.
Require disjoint canonical locations; reject overlapping roots, traversal,
unapproved external locations, prefix siblings and metadata/data/delete-file
references outside the authorized table root. Cover create/register, rename,
drop/recreate, relocation and refresh; never treat a name as stable identity.
Writes and maintenance need explicitly authorized operations, not `s3:*` by
default. No whole-bucket list; a table list must be prefix constrained. If a
supported layout cannot fit the session-policy limit re-qualified in D1
(historically 2048 normalized characters on 4.53), deny rather than broaden the policy.

Proposed Lakekeeper storage profile: `flavor=s3-compat`, `sts-enabled=true`,
explicit HTTPS `sts-endpoint`, reviewed `sts-role-arn`,
`sts-token-validity-seconds=900`, `remote-signing-enabled=false`, and
`sts-session-policy-principal` unset. Validate these against the actual pinned
Lakekeeper in D1. Only Lakekeeper holds the non-admin vendor S3 key, scoped to
its managed warehouse and trusted role. SeaweedFS holds the STS signing secret.
Neither secret reaches engines, the broker, logs or artifacts. Control APIs and
host/runner administration remain private, trusted infrastructure.

## 3. Per-engine design

### Trino

Enable `iceberg.rest-catalog.vended-credentials-enabled=true` in the qualification
profile, remove static S3 configuration and use the verified catalog machine
identity. The stock OPA plugin still authorizes every authenticated end user,
including row filters and masks; catalog vending does not replace it.

Trino's connector has a union of table grants, not the querying user's identity.
It is therefore an **enforcing-engine trust boundary**. Its private catalog
identity may receive credentials for protected tables only when deployment
isolation proves that users, Sail and PyIceberg cannot obtain that identity or
its credentials. A caller-set header naming Trino is insufficient. Verify binding
to the authenticated client and private deployment path; reject impersonation.
Keep arbitrary S3-path reads, alternate catalogs/connectors, file functions,
procedures and credential/config access unavailable to end users where they
could bypass OPA. D1 must identify the pinned Trino controls and D3 must test
attempted bypasses. If that isolation cannot be proven, deny protected-table
vending even to Trino and block that feature's acceptance.

Test SELECT and authorized INSERT/UPDATE/DELETE, maintenance and historical
reads with the existing exact row/snapshot assertions. Track worker credential
caches and refresh for queries longer than one session; an unbounded cache or
fallback is a failure, not an accepted compatibility exception.

### Sail, one instance per team

Keep each team gateway, namespace, machine identity and protected token file
separate. The gateway authorizes users for that team's Sail; the team's outbound
catalog identity determines its table scope. There is no per-user outbound
identity in Sail 0.7.3. Do not give a team machine identity the union of all teams.

Sail 0.7.3 already sends `X-Iceberg-Access-Delegation: vended-credentials`.
Today Lakekeeper returns keyless properties and Sail uses static keys.
Research as of 2026-11-29 shows that **both 0.7.3 and current main do not use
vended credentials**. See
[0.7.3 provider.rs](https://github.com/lakehq/sail/blob/v0.7.3/crates/sail-catalog-iceberg/src/provider.rs),
[current-main provider.rs](https://github.com/lakehq/sail/blob/02ef8baa50da073685e892819c19b2280ef157db/crates/sail-catalog-iceberg/src/provider.rs)
and [the Iceberg REST guide](https://github.com/lakehq/sail/blob/02ef8baa50da073685e892819c19b2280ef157db/docs/guide/catalog/iceberg-rest.md):
“Sail does not use vended credentials yet”. Main was inspected at
`02ef8baa50da073685e892819c19b2280ef157db`; it is research, not an integration pin.
Community [PR lakehq/sail#2932](https://github.com/lakehq/sail/pull/2932), applying
vended storage credentials, was closed on 2026-11-04. The
[maintainer requested a design discussion first](https://github.com/lakehq/sail/pull/2932#issuecomment-6626411133),
including cluster-mode support. There is no roadmap item to rely on.

**D3 should expect Sail to be BLOCKED.** Test 0.7.3 there with no static keys;
require actual access key/secret/session-token consumption through scoped S3
operations and an expiry boundary in a long-lived Spark session. A header or
successful table load alone cannot pass. Test independent teams, recreation,
long reads/writes and failed refresh with old cached tables. If it fails, Sail's
cutover stays blocked until a **released, qualified Sail** supports vending.
Upstream [0c8333a](https://github.com/lakehq/sail/commit/0c8333a349e5438e4b37fe984b9e3a45befc7bff)
only makes delegation configurable; it does not implement credential use. After a
qualified release, explicitly select vending. No Sail direct credential for a
table with fine-grained rules, even for a user allowed through Trino.

Two later options are **NOT decided or authorized**: join the upstream design
discussion (the owner posts), or evaluate an interim per-team SeaweedFS identity
scoped to that team's tables instead of a bucket-wide key. The latter would need
a separate design, revocation analysis, acceptance and owner decision; it is not
a fallback accepted by this STS cutover plan. No upstream posting in this work.

The existing `datopsis-authz token-broker` role is a **separate, independently
accepted sub-slice**, not part of the Sail vending acceptance. It only obtains
and refreshes each team's **OIDC bearer token** into its protected token file.
It never mints STS credentials or holds the vendor/signing secret. Bind issuer,
audience, client and team; atomically replace the file, restrict mounts, refresh
before expiry and fail closed on unavailable/expired tokens. T13's trusted
supervisor-issued token files stay labelled **fixture-only** until that sub-slice
passes its own lifecycle tests.

### PyIceberg

Replace explicit `client-managed` delegation with explicit `vended-credentials`;
remove environment, catalog properties, shared AWS files and credential-provider
fallbacks containing static keys. Verify the pinned FileIO's treatment of all
three temporary credential fields and expiration. Test fresh-process and retained
table/FileIO reads across expiry, refresh after a fresh authorization decision,
read-only write/delete denial, permitted writes and cross-table denial using
captured table-A credentials in a disposable test. Never log secret material.
For unsupported automatic refresh, require an explicit reload/new FileIO before
expiry with bounded failure; do not advertise transparent long-lived access.
Protected tables must return no direct credential through any catalog endpoint.

## 4. Credential lifecycle and honest revocation bounds

1. Authenticate and resolve current grants/groups with the existing fail-closed
   policy path. Recheck eligibility on every credential endpoint and refresh;
   do not authorize from stale token groups. Audit the decision before issuance.
2. Issue read-only or approved write/maintenance scope for exactly one table.
   Record table UUID/location version, operation scope, client/principal, policy
   revision, correlation ID and expiry; never record credentials or tokens.
3. Accepted lifetime: **900 seconds**. D1 must re-check that this is still
   SeaweedFS 4.55's minimum and that requested and returned lifetimes are enforced.
   A longer catalog default silently defeats the bound.
   Do not promise sub-900-second sessions without a newly qualified capability.
4. Accepted refresh at 600 seconds (300 seconds before expiry), plus bounded
   jitter/retry within the remaining lifetime. Verify each actual engine's
   scheduler; where it differs, record and test the supported behavior. Refresh
   always reauthorizes. Refusal cannot resurrect a cached static credential.
5. At expiration, the old credential is denied by storage. Outages may leave an
   already-issued credential usable until expiry; no new grant is issued while
   identity, decision, audit, catalog or STS dependencies fail.

T13 observed grant/group denial around 1 s; its fresh-request acceptance remains
under five seconds, and permanent C4's 30-second ceiling is unchanged. Neither
bound currently covers STS sessions, admitted queries, fetched files or data
already copied by a client.

Let R be the measured maximum delay from revocation acknowledgement to refusal
of **new credential issuance**, L=900 s, and S the maximum permitted storage clock
lag. A credential issued just before that refusal may still read the entire
allowed table and perform its permitted writes/deletes for up to **R + L + S**
after revocation. Owner-accepted bound: R <= 5 s, S <= 5 s, hence **910 seconds**
maximum for new storage requests, conditional on verified clock health. Fail
closed on issuance when clock health cannot establish S; monitor storage clocks.
An already issued credential is not recalled by denying its next refresh.
Requests admitted before expiry may complete later; streams, engine caches and
previously downloaded data have no promised 910-second erasure bound.

Test both sides: fresh issuance is denied within R using old OIDC tokens, while
an old STS credential remains usable only in its original scope until expiry,
and is refused after expiry with a valid unexpired control. Exercise reads and
writes separately, grant removal and live group removal, and a refresh racing
revocation. Report actual issue/expiry/revocation times and clock offsets.

The owner accepted this approximately 910-second routine revocation window.
No per-session revocation API is qualified on 4.55. Global STS signing-key rotation
plus restart must be qualified on 4.55 as a **disruptive, emergency-only operator
procedure** before relying on it. The historical #80 rotation result does not
carry over. Role trust/name changes plus restart are not accepted revocation
evidence. Emergency rotation does not replace routine expiry or promise
near-1-second invalidation of issued credentials.

## 5. Fine-grained tables: no direct credentials

Store a server-controlled, versioned access classification keyed by table UUID in
the authz resource store: `direct_allowed` only when **no** row filter, column
mask or later restrictive tag applies; otherwise `enforcing_engine_only`.
Unknown, unavailable, unclassified or inconsistent state denies direct vending.
Compute conservatively across all applicable rules/principals, including inherited
namespace rules, rather than just the rule visible to this caller. Clients cannot
set or clear this classification using Iceberg properties or request headers.

The Lakekeeper adapter must gate both load-table responses and separate storage
credential/refresh endpoints, including create/register responses and any
credential-bearing configuration route. D1 inventories the actual trait hooks:
if they cannot distinguish direct from trusted-engine callers and suppress keys
on every route, extend the integration in a reviewed owning-repo slice or block
vending. Do not assume ordinary table-read authorization covers issuance.
PyIceberg and every Sail team get no direct credential for these tables. Only the
isolated enforcing Trino identity described above can be eligible.

A new row/mask/tag restriction cannot invalidate an old STS session. Use a
restrict-first state machine: **pending → draining → effective**. Deny new
direct issuance before entering draining; remain there until the latest recorded
direct-credential expiry plus clock bound (and settle admitted operations), then
activate the rule as effective. Expose pending/draining/effective status and the
drain deadline in the API, durable audit and authorization explanations.
Emergency activation needs the qualified kill switch or must disclose the remaining direct-access window. Location changes and
policy/classification publication must be ordered so a concurrent refresh cannot
issue against an old classification. Test concurrent updates and deny on mismatch.

## 6. Components touched, by owning repository

| Repo | Planned responsibility; no changes made by this docs PR |
| --- | --- |
| `seaweedfs-ubi` | 4.55 via draft #88 (fixable Thrift blocks merge); re-qualify #80 STS on 4.55, then require the merged re-qualified STS revision; private non-admin vendor role, secret mounts, duration/rotation operational evidence. No upstream posting. |
| `lakekeeper-ubi` | Qualify the pinned STS storage profile and real policy generation; adapter hooks for issuance/refresh and fine-grained eligibility; action downscope and location validation; credential/audit redaction. Keep remote signing disabled for isolation. |
| `datopsis-authz` | Versioned whole-table classification with visible pending/draining/effective state in API, audit and explanations; verified enforcing-engine identity, current groups/grants and durable issuance decisions; independently accepted OIDC token-broker sub-slice, never STS. |
| `lakehouse-integration` | Branch qualification profile then gated cutover; identical native D assertions, C1–C8/T13 regression, TLS negatives, sanitized evidence, static-key absence and removal checks; update as-built docs/diagrams when implemented. |
| `sail-ubi` | D3 tests 0.7.3 without static keys, expects BLOCKED; keep cutover blocked until a released, qualified Sail supports vending; keep team isolation and TLS. |
| `trino-ubi` | Qualify stock vending, caches/refresh and OPA enforcement under the pinned engine; prevent alternate direct-path bypass; keep existing CVE gates and draft-pin limitations. |

## 7. Slices and acceptance contract

D IDs are additions, never replacements for permanent
[C1–C8](AUTHZ-PLATFORM-PLAN.md#5a-mandatory-backend-acceptance-suite), T1–T12,
[T13](T13.md), strict provenance, TLS and canary assertions. Each case starts
BLOCKED; missing prerequisites or missing evidence cannot count as PASS. Run
identical assertions on native amd64 and arm64, no emulation. Use disposable
fixtures only; mocked destructive API tests reject missing/empty IDs before delete.

| Slice | Work and go/no-go evidence | Added acceptance tests |
| --- | --- | --- |
| D1: compatibility and boundaries | Branch-only #88-based plus #80-on-4.55 pins (combined SHA to follow); re-qualify storage policy/condition behavior, 900 s minimum and requested/returned lifetime enforcement; inventory catalog hooks, refresh and Trino trust controls. Owner check-in before implementation continues. | D01 authorized real Lakekeeper issuance yields a table-A session, exact real-engine reads/writes with all temporary fields and no static fallback; D02 table-A credential is denied table B, sibling prefixes, another bucket and unconstrained listing, with object ground truth; D03 a read-only credential is denied writes/deletes/copy/multipart changes while reads pass. Use actual supported clients, not just an SDK imitation; Sail 0.7.3 qualification is explicitly D3 and must not be counted as passing here. |
| D2: issuance policy and lifecycle | Authz eligibility, adapter coverage, audit, 900 s lifetime and refresh; broker as a separate, independently accepted sub-slice. | D04 denied/unknown client, wrong team, forged identity and unclassified/protected table get no direct credential on every issuance route; D05 an expired credential is denied, a tampered policy/token is denied and a valid control succeeds; D06 refresh reauthorizes, grant/group revocation denies new issuance within R, old credentials obey the measured residual bound, and dependency/audit outages fail closed for issuance. |
| D3: engine qualification | Trino first, PyIceberg, then test Sail 0.7.3 per team; expect Sail BLOCKED. Its cutover waits for released, qualified vending support; no broad-key fallback. | D07 exact T13 row filters/masks survive with the trusted Trino connector, direct PyIceberg/Sail requests get no credential, impersonation and arbitrary-path bypasses are denied; D08 long-lived sessions cross expiry with supported refresh or explicit bounded failure, no silent fallback, two teams remain isolated; D09 the independently accepted broker sub-slice proves token replacement, expiry, outage and wrong-team use fail closed; fixture-only token files do not count as broker acceptance. |
| D4: gated cutover and cleanup | Only after merged STS revision is re-qualified on 4.55, all image gates pass and the owner check-in approves cutover: reviewed pins/profile, remove static identities and copies, update as-built docs. Owner reviews both native reports before merge. | D10 engines hold no static key in environment, mounts, configuration, shared AWS files or provider chain; old engine keys are denied at S3; fresh/recreated containers work only with vended credentials; credential omission fails. D11 pending → draining → effective classification transitions expose status/deadline in API, audit and explanations, deny new direct credentials while draining, and wait through latest recorded expiry plus clock bound; concurrent refresh, create/register, rename/drop/recreate and location changes cannot leak/broaden access. D12 all unchanged C1–C8/T13 and relevant exact read/write/restart/crash/maintenance/TLS/canary assertions pass with scoped storage. |

D10 includes removing the old engine identities from SeaweedFS's static identity
configuration, deleting generated secret files and mounts, and recreating engines.
Scanning configuration alone is insufficient: attempt S3 with each retired key
and require denial. Lakekeeper's private vendor key is not an engine key; retain
and audit that explicit exception. The isolated T9 diagnostic remains separate
from table isolation; retain its exact canary without giving normal engines a
bucket-wide key. D1 must design scoped diagnostic provisioning that preserves
its assertions; if impossible, block cutover and ask the owner, never drop T9.

### CI placement and cost estimate

Reuse the existing native owning-repo jobs, required `Integration` and the
nightly/manual T13 jobs. T13 stays **nightly + on demand, never pull_request**.
Future implementation PRs add cheap policy/adapter unit contracts to existing
required checks and long D tests to nightly/on-demand T13; mandatory branch
qualification runs on both native CPUs before each cutover;
workflow edits need their own review. This docs PR changes no workflow or pin.
The existing diagram XML/LF check globs all SVGs and covers the new target; its
PNG loop names only the older diagrams, so no new rendered CI artifact is claimed.

Planning estimates, not measured Phase D performance:

| Work | Incremental native runner minutes | Expected wall-time impact |
| --- | --- | --- |
| Docs PR | No added runtime workload; existing required jobs still run on both CPUs | Diagram validation <5 min; existing full Integration duration unchanged in scope |
| D1/D3 real engines and path-denial matrix | 5–10 per CPU, 10–20 total per qualification run, excluding cold images | 5–10 min with parallel native jobs |
| D2 real 900 s expiry/refresh/revocation | 16–20 per CPU, 32–40 total; share one expiry interval across cases | 16–20 min; clock-manipulated unit tests do not replace this run |
| D4 recreation/regression additions | 3–8 per CPU, 6–16 total beyond existing regression | 3–8 min; measure before deciding final placement |

A combined D nightly profile should budget roughly 25–38 additional minutes per
CPU (50–76 runner minutes total), with shared waits; do not blindly sum overlapping
measurements. Existing documented required Integration baseline is about 26 min
per CPU; historical warm T13 was about 5–6 min per CPU, not a guarantee. Cold image
builds are additional and can dominate. #80's native image jobs took about 32/33
minutes on 4.53; these are historical cost references, not reusable 4.55
qualification evidence. Do not rebuild inputs merely for this docs plan.
Report actual job timestamps, per-CPU durations, cache state and summed runner
minutes in every implementation slice; reassess estimates after D1.

Workers run lightweight local checks only. All image builds, downloads/unpacking,
scanners, runtime and architecture qualification run in existing Actions jobs.
Watch one PR check stream, read failure logs/artifacts, and do not rerun unchanged
expensive jobs. Preserve native gates, MSRV/toolchain rules, pinned verified tools,
lock/toolchain-correct cache keys and strict provenance. If touched artifact
acquisition lacks the standing retry contract, implement up to three attempts
with backoff for connection errors, timeouts, 429 and 5xx only, checking size and
SHA-256 every attempt with mocked tests; no mirror. No acquisition code is touched
by this plan.

## 8. Risks and limitations

- SeaweedFS 4.55 changes policy/condition evaluation: historical #80 evidence
  on 4.53 cannot qualify it. Draft #88 remains blocked by fixable Thrift. Real
  Lakekeeper/engine compatibility remains unproven; Sail 0.7.3 and inspected main
  do not consume vended credentials, so D3 should expect Sail to be blocked.
- Static identities still work until explicitly removed. Credential-provider
  chains and persistent engine caches can hide accidental fallback.
- Trino's union identity is privileged: a compromised trusted engine can expose
  its granted tables. Vending isolates table credentials, not a compromised host
  or an enforcing engine's own legitimate access. No claim of per-user storage
  sessions for Trino or per-user outbound Sail identity.
- A policy change cannot recall files or an unexpired session. Fine-grained
  transitions must drain direct credentials before declaring enforcement active.
- Clock drift, refresh storms, long queries and outages affect both availability
  and the stated residual bound. Retry only within lifetime; never extend scope.
- Writes, external locations, time travel and maintenance can need more objects
  than a naive data-prefix policy. Test real layouts without broadening to a bucket.
- Historical #80 rotation evidence is single-host and on 4.53; re-qualify the
  disruptive emergency procedure on 4.55. Multiple gateways remain unqualified.
  Do not infer production readiness.
- Owning image CVE gates remain independent; a functional green result cannot
  waive them. Current T13 evidence is historical, not a guarantee of current CI:
  [nightly run 46254963569](https://github.com/datopsis/lakehouse-integration/actions/runs/46254963569)
  failed on amd64 and passed on arm64. Diagnose that baseline separately before
  implementation acceptance; this docs PR does not repair runtime failures.

## 9. Owner decisions (2026-11-29)

All nine decisions below are approved. Implementation still follows slice gates
and an owner check-in after each; this PR remains docs only.

1. **GO and order:** D1 → D2 → D3 → D4, with an owner check-in after each.
2. **Revised base: SeaweedFS 4.55, superseding 4.53.** STS/IAM policy and condition
   changes mean 4.53 evidence does not carry over. Draft seaweedfs-ubi #88 cannot
   merge with fixable `github.com/apache/thrift` v0.24.0; upstream master has
   v0.25.0, expected in the next release. D1–D3 use branch-only #88-based commits
   and #80 re-qualified on 4.55 (combined SHA to follow). Main cutover still needs
   the merged STS revision, re-qualified, plus all image/native gates.
3. **Lifetime/revocation accepted:** 900 s sessions, refresh at 600 s, R <= 5 s,
   S <= 5 s, approximately 910 s window for new storage requests. D1 re-checks
   4.55's minimum and enforcement of requested/returned lifetimes. Admitted work
   may finish later; previously copied data is outside this bound.
4. **Restrict-first:** whole-table classification; deny on unknown. New
   fine-grained rules go **pending → draining → effective**, draining until the
   latest recorded direct-credential expiry plus clock bound. State/deadline must
   be visible in API, durable audit and explanations.
5. **Trusted Trino exception:** only the verified isolated enforcing connector
   after bypass tests pass; otherwise protected tables stay blocked.
6. **Sail:** test 0.7.3 in D3 and expect BLOCKED based on the research in section 3.
   If it fails, Sail cutover stays blocked until a released, qualified Sail
   supports vending. Neither 0.7.3 nor inspected main uses vended credentials;
   #2932 was closed on 2026-11-04 for design discussion first, with no roadmap
   item. Two later options remain **NOT decided**: owner-posted upstream design
   discussion, and an interim per-team SeaweedFS identity scoped to team tables
   instead of a bucket-wide key. Neither is authorized by this decision.
7. **Token broker:** separate, independently accepted sub-slice using the existing
   `token-broker` role; never an STS role or vendor key. Fixture token files stay
   labelled fixture-only until acceptance.
8. **CI:** contracts in required checks; long D tests in nightly/on-demand T13;
   mandatory branch qualification on both native CPUs before each cutover.
   Measure CI cost after D1; preserve every existing gate/assertion.
9. **Emergency revocation:** qualify STS signing-key rotation plus restart as a
   disruptive, emergency-only operator procedure. Routine revocation remains
   the approximately 910-second bound.
   Future investigation (owner 2026-11-29): [granular STS revocation](ROADMAP.md) for a single session, principal or table credential; not scheduled and does not block Phase D.

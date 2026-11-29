# Phase D plan: catalog-controlled data access

Status: **plan for owner review**, 2026-11-29. The owner approved Phase D planning
on that date; implementation requires a separate go and an owner check-in after
each slice, as in [the authorization MVP](AUTHZ-PLATFORM-PLAN.md).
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
vending only. SeaweedFS stays **4.53**.

Gates, in order:

1. Owner approves this plan's implementation slices and resolves section 9.
2. A branch-only qualification may use seaweedfs-ubi PR #80's immutable commit
   `83fed229d23ccf583ecf1b04818f64c1a86023a4`, following the deliberate unmerged
   Trino test-pin pattern. It is **not** a main-path or release authorization.
3. **No vending switch on main until #80 merges**, its merged revision is reviewed,
   and all owning image security/provenance gates and both native integration
   gates pass. Any different merged SHA needs qualification, not an assumed pass.
4. Each engine must prove real use, refresh and expiry of vended credentials with
   no static fallback. A failed engine blocks its cutover; never restore a broad
   key to make a vending profile pass.
5. Main-path cutover removes engine static keys from storage configuration as well
   as containers. Until then the current static profile remains explicitly a
   test baseline, without claiming Phase D isolation.

[SeaweedFS #80](https://github.com/datopsis/seaweedfs-ubi/pull/80) is open and
intentionally unmerged at planning time. Its
[native evidence](https://github.com/datopsis/seaweedfs-ubi/actions/runs/43069716059)
qualifies cross-table denial, read-only scope, expiry and tampered session policy
on both CPUs, and an entrypoint refusal of STS without TLS. It does **not** prove
Lakekeeper or any real engine uses that path. The pinned
[STS profile and limits](https://github.com/datopsis/seaweedfs-ubi/blob/83fed229d23ccf583ecf1b04818f64c1a86023a4/docs/STS.md)
are the input to slice D1, not new integration evidence.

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
supported layout cannot fit the qualified session-policy limit (2048 normalized
characters), deny rather than broaden the policy.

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
**Actual STS use and refresh are unknown.** D1 must run 0.7.3 with no static keys,
prove access key/secret/session-token consumption through actual scoped S3
operations, and cross an expiry boundary in a long-lived Spark session. A header
capture or successful table load alone cannot pass. Test independent teams,
recreation, long reads and writes, and failed refresh with old cached tables.

If 0.7.3 fails, stop its slice and report the exact capability gap. Recommend
waiting for a reviewed upstream release, not patching or assuming an unreleased
version works. Upstream
[0c8333a](https://github.com/lakehq/sail/commit/0c8333a349e5438e4b37fe984b9e3a45befc7bff)
makes delegation configurable; it is unreleased and does not prove STS use.
After a qualified release, explicitly select vending. No Sail direct credential
for a table with fine-grained rules, even for a user allowed through Trino.

The `datopsis-authz token-broker` role, if implemented in this slice, only obtains
and refreshes each team's **OIDC bearer token** into its protected token file.
It never mints STS credentials or holds the vendor/signing secret. Bind issuer,
audience, client and team; atomically replace the file, restrict mounts, refresh
before expiry and fail closed on unavailable/expired tokens. T13 currently uses
a trusted supervisor; broker lifecycle needs its own tests before replacing it.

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
3. Recommend **900 seconds**, SeaweedFS 4.53's minimum, and enforce the requested
   and returned lifetime. A longer catalog default silently defeats the bound.
   Do not promise sub-900-second sessions without a newly qualified capability.
4. Proposed refresh at 600 seconds (300 seconds before expiry), plus bounded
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
after revocation. Proposed acceptance: R <= 5 s, S <= 5 s, hence **910 seconds**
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

Owner options: accept this bounded window (recommended), accept longer lifetimes
with an explicitly larger window, or require a shorter bound and block rollout
pending a qualified revocation/short-session capability. SeaweedFS 4.53 has no
qualified per-session revocation API. Global signing-key rotation plus restart
was tested in #80 and can be an emergency, disruptive kill switch; qualify the
operational procedure here before relying on it. Role trust/name changes plus
restart are source-described, not measured revocation evidence. Neither is a
routine near-1-second grant-revocation promise.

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
restrict-first transition: deny new direct issuance, wait until the latest recorded
expiry plus clock bound (and settle admitted operations), then activate/report
the fine-grained rule as effective. Emergency activation needs the qualified kill
switch or must disclose the remaining direct-access window. Location changes and
policy/classification publication must be ordered so a concurrent refresh cannot
issue against an old classification. Test concurrent updates and deny on mismatch.

## 6. Components touched, by owning repository

| Repo | Planned responsibility; no changes made by this docs PR |
| --- | --- |
| `seaweedfs-ubi` | Merge gate #80, stay on 4.53; reuse TLS-only STS profile and native session-policy tests; private non-admin vendor role, secret mounts, duration/rotation operational evidence. No upstream posting. |
| `lakekeeper-ubi` | Qualify the pinned STS storage profile and real policy generation; adapter hooks for issuance/refresh and fine-grained eligibility; action downscope and location validation; credential/audit redaction. Keep remote signing disabled for isolation. |
| `datopsis-authz` | Versioned direct-access classification, verified client/enforcing-engine capability, current group/grant checks and durable issuance decisions; optional per-team OIDC token-broker lifecycle, separate from STS. |
| `lakehouse-integration` | Branch qualification profile then gated cutover; identical native D assertions, C1–C8/T13 regression, TLS negatives, sanitized evidence, static-key absence and removal checks; update as-built docs/diagrams when implemented. |
| `sail-ubi` | Prove 0.7.3 STS use/refresh with no static key, document exact limits; release bump only after review if required; keep team isolation and TLS. |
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
| D1: compatibility and boundaries | Branch-only #80 pin; inventory catalog hooks, engine refresh, Trino trust controls and actual STS policy. Owner check-in before implementation continues. | D01 authorized real Lakekeeper issuance yields a table-A session, exact real-engine reads/writes with all temporary fields and no static fallback; D02 table-A credential is denied table B, sibling prefixes, another bucket and unconstrained listing, with object ground truth; D03 a read-only credential is denied writes/deletes/copy/multipart changes while reads pass. All three clients tested, not just an SDK imitation. |
| D2: issuance policy and lifecycle | Authz eligibility, adapter coverage, audit, 900 s lifetime and refresh; optional broker as a separate sub-slice. | D04 denied/unknown client, wrong team, forged identity and unclassified/protected table get no direct credential on every issuance route; D05 an expired credential is denied, a tampered policy/token is denied and a valid control succeeds; D06 refresh reauthorizes, grant/group revocation denies new issuance within R, old credentials obey the measured residual bound, and dependency/audit outages fail closed for issuance. |
| D3: engine qualification | Trino first, PyIceberg, then each team's Sail. Block any unsupported engine; no broad-key fallback. | D07 exact T13 row filters/masks survive with the trusted Trino connector, direct PyIceberg/Sail requests get no credential, impersonation and arbitrary-path bypasses are denied; D08 long-lived sessions cross expiry with supported refresh or explicit bounded failure, no silent fallback, two teams remain isolated; D09 broker token replacement, expiry, outage and wrong-team use fail closed if the broker is adopted. |
| D4: gated cutover and cleanup | Only after #80 merge and owner go: reviewed pins/profile, remove static identities and copies, update as-built docs. Owner reviews both native reports before merge. | D10 engines hold no static key in environment, mounts, configuration, shared AWS files or provider chain; old engine keys are denied at S3; fresh/recreated containers work only with vended credentials; credential omission fails. D11 classification transitions, concurrent refresh, create/register, rename/drop/recreate and location changes cannot leak/broaden access. D12 all unchanged C1–C8/T13 and relevant exact read/write/restart/crash/maintenance/TLS/canary assertions pass with scoped storage. |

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
checks and D storage assertions to those existing profiles as appropriate;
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
minutes; reuse evidence, do not rebuild unchanged inputs merely for this plan.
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

- Real engine and Lakekeeper compatibility is unproven despite #80's storage
  evidence. Sail's header is insufficient; capability failures block slices.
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
- #80's rotation evidence is single-host; multiple gateways and operational
  emergency revocation remain unqualified. Do not infer production readiness.
- Owning image CVE gates remain independent; a functional green result cannot
  waive them. Current T13 evidence is historical, not a guarantee of current CI:
  [nightly run 46254963569](https://github.com/datopsis/lakehouse-integration/actions/runs/46254963569)
  failed on amd64 and passed on arm64. Diagnose that baseline separately before
  implementation acceptance; this docs PR does not repair runtime failures.

## 9. OWNER DECISIONS (numbered, recommendations pending)

1. **Implementation go and slice order.** Recommend D1 → D2 → D3 → D4 with an
   owner check-in after each; planning approval alone does not authorize cutover.
2. **Test pin and merge gate.** Recommend the full #80 SHA above for branch-only
   tests, retain 4.53, and require #80 merge plus reviewed merged-pin evidence
   before main vending. No change to that gate is proposed.
3. **Lifetime and revocation window.** Recommend 900 s sessions, refresh target
   600 s, R <= 5 s and clock lag S <= 5 s: accept up to 910 s of scoped new storage
   requests after revocation, plus admitted-operation completion. Alternative:
   block rollout for a shorter qualified bound; longer sessions enlarge the risk.
4. **Protected-table classification and transitions.** Recommend conservative
   table-wide `enforcing_engine_only`, default deny on unknown state, and a
   restrict-first expiry drain before new fine-grained rules become effective.
5. **Trusted Trino exception.** Recommend allowing protected-table vending only
   to the verified, isolated enforcing connector after bypass tests pass. If the
   boundary cannot be proven, deny it and block protected-table acceptance.
6. **Sail compatibility failure.** Recommend test 0.7.3 first; if it cannot use or
   refresh STS, wait for a qualified upstream release and keep its cutover blocked.
   Configurable delegation alone is insufficient; no unreleased bump assumed.
7. **Token broker scope.** Recommend an independently accepted OIDC lifecycle
   sub-slice using the existing `token-broker` role, no STS role or vendor key.
   Until accepted, label supervisor-issued token files as fixture-only scaffolding.
8. **CI cost and placement.** Recommend cheap contracts in required checks,
   real long-lifetime D tests in existing nightly/manual T13, plus mandatory
   branch qualification on both CPUs before each storage cutover. Preserve every
   current required assertion; measure cost after D1 before approving additions.
9. **Emergency revocation operations.** Recommend qualify global signing-key
   rotation/restart as a disruptive operator procedure, not routine grant
   revocation; do not rely on unmeasured role-change invalidation or multiple
   gateways. Decide whether that blast radius is acceptable before production use.

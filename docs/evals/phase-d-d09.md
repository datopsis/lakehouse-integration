# D09 token broker integration (on demand)

## Coordinator renewal follow-up (repinned for one combined dispatch)

The next D09 run will set
`iceberg.rest-catalog.oauth2.token-exchange-enabled=false` on every generated
Trino Iceberg REST catalog, for both ordinary and enforcing Trino instances.
This override is installed only through the D09 wrapper; other catalog settings,
client bindings, TLS/mTLS, grants, expiry checks and the failing measurement
assertion are retained. The coordinator supplied authz PR #19 at
`46ddafe3e13ecf9b9a2f384818b0bee13f899832`, now pinned only in
`phase-d09.pins.json`. It retains the broker and decisions while adding fixed
pre-admission `result.refusal_code` values; the existing read-only Sail capture
already retains that result field. One combined native dispatch follows this
repin. The native results below describe the previous code head only and do not
qualify this new authz pin or the Trino renewal changes.

Two new mandatory observations, `D09_trino_ordinary_renewal` and
`D09_trino_enforcing_renewal`, query exact counts on the retained Trino instances
strictly after the original catalog-token TTL. Existing long windows provide
the elapsed time; no TTL shortening, token rewriting or engine restart is added.
The separate human ingress fixture JWT is renewed as before, so this measures
catalog authentication rather than a stale human login.

The supervisor reads the actual `trino-catalog` TTL from Rauthy's verified TLS
client API and its persisted `TokenIssued` events from the events API. Only the
fixture supervisor key gains `Clients/read` and `Events/read`; broker and gateway
credentials are unchanged. Rauthy already generates/persists these events at
Info by default. Records retain only client ID, grant type, event ID and time;
no token response, client secret, authorization header or HTTP body tracing.
Each observation requires a later `client_credentials` issuance after the
startup/control burst, a successful exact-row query beginning after the initial
issuance plus TTL, and no Rauthy token-exchange refusal/400 in that instance's
window. Fresh grant events alone cannot turn a failed query into PASS.

Both Trino measurement helpers now retain sanitized error bodies (including
nested causes) and unexpected results in `measurement_errors` **before** the
existing success assertion, including all-failed batches. Renewal observations
also save their sanitized query response before consulting the event API.
Credential fields, registered secrets and bearer values are redacted; transport
exceptions continue to fail the original gate.

### T13/main follow-up (outside this PR)

The shared authenticated T13 builder in `integration/auth_trino.py` omits this
setting, as do the existing D1/D2/D3 callers. The pinned Trino 484 configuration
dump in the previous native artifacts shows the effective default is `true`.
It therefore does **not** already use D09's explicit `false` setting. A separate
follow-up should review applying this setting and the post-TTL grant evidence
to the shared authenticated fixture after D09's combined qualification.

The required unauthenticated fixture's
`integration/trino/catalog/iceberg.properties` also has no explicit setting,
but uses `iceberg.rest-catalog.security=NONE` and static fixture storage keys;
it does not exercise this OAuth renewal path. Neither that file, the shared
T13 builder, `images.lock.json`, nor the required Integration workflow is changed
by this renewal follow-up. Sail capture and behavior are unchanged.

## Previous inspected native run

**Every D09 broker case passed on native amd64 and arm64. The overall on-demand
profile is RED:** the preserved D3 ordinary Trino measurement gate failed after
the long window (0/8 exact-row successes on each CPU). No assertion was weakened
or waived. Sail table loads remain BLOCKED. No authz or engine source was changed.

[Native run 47055361422](https://github.com/datopsis/lakehouse-integration/actions/runs/47055361422)
tested integration `4f9bd05`, with
[amd64](https://github.com/datopsis/lakehouse-integration/actions/runs/47055361422/job/144077371720)
and [arm64](https://github.com/datopsis/lakehouse-integration/actions/runs/47055361422/job/144077371390).
[Extracted sanitized evidence](phase-d-d09-native.json) preserves per-case results,
claims, expiry timestamps, audit rows, pins and provenance. All image builds and
strict provenance passed on both native CPUs; cached images repeated the same
pin/lock/CPU checks. The unchanged required Integration gate passed on both CPUs
in [run 47055362473](https://github.com/datopsis/lakehouse-integration/actions/runs/47055362473).

These are independently scoped broker observations, not a green whole-profile
or image security qualification. Detailed upstream investigation is retained
only in the owner's private `d09-upstream.md`; nothing was posted upstream.

`phase-d09` is an explicit manual choice in the existing T13 workflow. Schedules
keep `t13`; pull requests never execute this profile. `images.lock.json` and the
required Integration workflow are unchanged. The owner-approved overrides are
in `phase-d09.pins.json`: authz `f8abc6b1a78e2b88c840c52705dcab2c1aadd0ae`,
SeaweedFS `a4d465832872ef47e29e58d6bcda54ff751007c8`, Trino
`dfd221990f0cb5b85a4e940c464cb0b8145d9e21`; all other pins inherit main.

## Deployment under test

Two broker containers use distinct existing machine clients/audiences
`d1-reader` and `d1-peer`, independently generated client secrets, and real enabled
renewal users in `lake-readers` / `no-access`. Renewal users are not machine
allowlisted. Each broker receives its own client secret, the decision-only key
and a separate audit SELECT/INSERT-only database login through private 0400
files. TLS verification remains mandatory. The decision key's shared trusted
scope remains the design's accepted limitation.

Each team has a separate bounded 64 KiB tmpfs, UID 10001, directory 0700, token
0400. Its broker alone has a writable container mount; its Sail gets the whole
directory read-only. Brokers have no listener, no capabilities, read-only roots,
no core dumps, and a private internal network reaching only Rauthy and the
serve/audit database namespace. They have no STS, storage, vendor or management
credentials. Shared-host root remains trusted.

The D09 path stops on failed broker prerequisites. It never uses supervisor
issuance as a fallback. The main T13 path retains its **fixture only** supervisor
files. Sail receives no static S3 key in D09, including its initial launch.

Fresh signed clock observations measure the colocated services against their
shared runner kernel. This is measured fixture evidence, not production NTP or
multi-host clock qualification.

## Native observations

| Case | amd64 | arm64 |
| --- | --- | --- |
| Provisioning, private files, audit-only login, tmpfs | PASS | PASS |
| Genuine Rauthy `azp` / subject / audience, 900 s lifetime; catalog 200 | PASS | PASS |
| Replacement at iat+600 s before expiry; whole old/new concurrent reads, UID/mode | PASS | PASS |
| Real Rauthy outage; old JWT receiver 403, file cleanup, fresh recovery 200 | PASS | PASS |
| In-flight renewal-principal removal; no publication intent after removal | PASS (0.388 s) | PASS (0.400 s) |
| Human removal, another same-team human admitted, fresh broker publication continues | PASS (0.525 s) | PASS (0.702 s) |
| Wrong-team catalog use 404, absent cross-team mounts, Sail write attempt EROFS | PASS | PASS |
| Actual broker/Sail argv/environment, logs and broker audit secret inspection | PASS | PASS |
| Sail retained process with fresh Spark sessions, after original JWT expiry | Verified catalog permits observed | Verified catalog permits observed |
| Retained Spark-session file rereading / full Sail consumption | BLOCKED | BLOCKED |
| D3 Sail 403 origin with fresh unexpired broker token | Gateway, pre-verification | Gateway, pre-verification |
| Preserved D3 ordinary Trino measurements after long window | FAIL (0/8) | FAIL (0/8) |
| Other preserved D3 cases, including protected Trino, PyIceberg/STS expiry | PASS | PASS |

Concurrent readers made 116,220 / 116,226 reads for A/B on amd64 and
115,179 / 115,171 reads on arm64 (exact counts in the extract). Every observation
was a complete known old/new token, owned by UID 10001, mode 0400. Renewal was
before the original expiry. The real outage left no new publication; expired
copies failed again after recovery while fresh copies succeeded.

The renewal case held a genuinely acquired token before its final live-group
check. After acknowledged removal it recorded `broker_membership_refused`, zero
new intent/replacement rows and no token file, then recovered after restoration.
Human removal separately returned `PERMISSION_DENIED`; another team-A human's
`SELECT 1` succeeded and broker A published a fresh token while that human stayed
removed. No individual-human invalidation of the shared machine JWT is claimed.

The retained Sail processes start before replacement. Initial table-load
observations precede lifecycle injections and use fresh, unexpired tokens.
`d09_sail_initial` records unauthenticated and team authz audit rows, Sail debug
logs with `RUST_LOG=sail_catalog_iceberg=debug`, and SeaweedFS request statuses.
A passive Fluent JSON collector uses a local Unix socket and retains only
status, operation, object path, error code and source address; no HTTP headers,
query strings, credential IDs or bodies. Later D3 observations are distinguished
from the initial failure: the old broker token may already be expired then.

## Sail 403 origin and replacement observation

Both initial team windows used unexpired, broker-issued tokens. Each had four
`cedar_permit` rows for its machine principal and **two denied
`catalog_request_refused` rows under `unauthenticated`**, one per table load.
The SeaweedFS audit capture was working (its global nonempty-control assertion
passed), but recorded **zero S3 requests in those Sail windows**. This settles
the original D3 ambiguity: the 403 is emitted by the catalog gateway **before
verified-principal admission**, not by a missing Cedar grant, issuance policy or
SeaweedFS. The fixed refusal code does not identify the precise rejected request
field. No request-shape or policy workaround was attempted.

`RUST_LOG=sail_catalog_iceberg=debug` was set on both Sail processes. They emitted
no debug lines in either measured window; the empty capture is recorded as-is.
The Sail transport controls passed; table loads returned `INTERNAL` with the
original `403 Forbidden`, with zero team credential issuances.

After replacement and actual expiry of the original JWT, fresh Spark sessions
against the **same Sail processes** again produced verified team-principal Cedar
permits before the separate pre-verification refusal. This is evidence that
those fresh-session catalog calls consumed a nonexpired replacement. It does
not qualify a retained Spark session or successful table/storage consumption.
The runtime's conservative rereading placeholder remains BLOCKED in the raw
record; this narrower observed authentication behavior is not promoted to full
Sail acceptance.

## Remaining gate failure

The preserved ordinary Trino measurement control failed with 0/8 successful
exact-row counts after the long broker window on both CPUs. Its query-result
error bodies were not retained, so its precise cause is **not verified** here.
The separate protected-listener Trino instance, exact row filters/masks,
impersonation, arbitrary-path refusals and credential-extraction checks all
passed. The failing assertion remains mandatory and keeps this on-demand run
red. No engine/authz patch, restart workaround for that control, or exemption
was applied. Code work stopped at the pinned-engine renewal investigation;
upstream details remain only in the private report.

## Limits and unverified behavior

- No D4 cutover, Sail vending qualification, engine workaround or owner-source
  change. A successful broker file replacement alone does not establish that
  Sail reopens that pathname. Spark client sessions here are fresh; the engine
  process is retained. The separate Trino human fixture login is refreshed
  after the long broker window, before D3's short-query controls; this is not
  evidence of a retained Trino login or session across expiry.
- Renewal-removal instrumentation briefly holds the acquired-token audit event
  with an operator-created trigger and advisory lock in the disposable fixture
  database. A genuine Rauthy grant is already acquired before removal; releasing
  the hold exercises the broker's final live-group check. This changes neither
  broker code nor audit privileges, and is removed after the case.
- Malformed/TLS/JWKS/429/5xx, unsafe paths, wrong
  issuer/client/secret, elevated audit login and audit/clock outages were
  qualified in upstream native mocks. Those results
  do not become real-stack PASS claims here.
- No production deployment, HA, stolen-token immediate invalidation, cancellation
  of admitted work, or erasure of copied data. Existing security gates remain
  independent; no exemption is implied by runtime success.

[Broker topology](../diagrams/token-broker-integration.svg).

## Validation history

Local lint, formatting, workflow security lint, unit tests, YAML safe loading,
SVG XML and LF checks passed. No image build, runtime probe, artifact acquisition
or architecture test was reproduced locally; reports were read from Actions.
The first dispatch was cancelled after review found the missing D09 cache-key
selector. Run 47045886011 passed image provenance on both CPUs, then failed on a
fresh-workspace capture-directory bug; it provides no broker runtime evidence.
The superseded 47052660720 run was cancelled for the human-fixture timing
correction. None is substituted for the final native run above. No unchanged
expensive workflow was manually rerun.

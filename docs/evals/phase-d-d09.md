# D09 token broker integration (on demand)

## Approved observer correction and authz PR #20 repin

The coordinator approved restoring the diagnostic observer's private nginx temp
paths and checking startup before hostname registration. FastCGI, uWSGI and SCGI
temporary paths now use the existing private `/tmp` tmpfs, alongside client-body
and proxy temporary paths. Read-only root, verified TLS, header/body forwarding
and the metadata-only log format remain unchanged.

The shared launcher's automatic runner hostname registration is deferred for
this observer. The fixture checks that the container is running and runs
`nginx -t -c /config/nginx.conf` inside it before registering the TLS hostname.
Startup failures retain sanitized logs and the original error; a later setup
attempt reports that failure instead of a misleading directory-exists error.
Mocked unit checks cover exited processes, invalid nginx configuration, startup
ordering and all five temp-path families under the writable private tmpfs.
No runtime qualification is claimed for this correction yet.

The coordinator supplied authz PR #20
`05a45e2c67de62605cf53aa6bf13625aa824c783`, stacked on PR #19, to canonicalize
unreserved percent-escapes once while preserving dangerous-encoding refusals.
Only the D09 pin and its exact pin/cache expectations are updated. ONE combined
diagnostic dispatch will observe where Sail stops after the gateway and the
ordinary Trino post-outage timeline/recovery; results are pending inspection. Existing
acceptance assertions, engine/authz source, main/required configuration and
`images.lock.json` remain unchanged. The earlier failed diagnostic below remains
historical evidence, including its unverified Trino observations.

## Coordinator diagnostic dispatch: partial result, observer startup failure

[The one requested diagnostic dispatch 47090116276](https://github.com/datopsis/lakehouse-integration/actions/runs/47090116276)
completed on native amd64 and arm64 at integration
`49145c42c5b6a1575fde282a07c54a7c303e4d0e`. Both jobs are RED. The
[extracted evidence](phase-d-d09-diagnostic-native.json) distinguishes the working
Sail raw-request capture from the failed Trino diagnostic setup. All eight broker
cases passed again. No second diagnostic dispatch or retry was made.

Sail's initial team A/B loads were captured with only method, raw `$request_uri`
and HTTP status in the nginx access format. Table requests have no query string:

```text
amd64:
GET /catalog/v1/073a69b0%2Def08%2D11f1%2D94fd%2Dc73bd8f0ee13/namespaces/d1/tables/a -> 403
GET /catalog/v1/073a69b0%2Def08%2D11f1%2D94fd%2Dc73bd8f0ee13/namespaces/d1/tables/people -> 403
arm64:
GET /catalog/v1/221c4bc2%2Def08%2D11f1%2D8c0b%2D8bbbdd59dcf8/namespaces/d1/tables/a -> 403
GET /catalog/v1/221c4bc2%2Def08%2D11f1%2D8c0b%2D8bbbdd59dcf8/namespaces/d1/tables/people -> 403
```

Both teams produced those exact requests on each CPU. The initial and later
authz rows again report `path_encoding_ambiguous` before principal admission.
Detailed upstream interpretation, specification citations and proposed changes
are stored only in the owner's private `d09-upstream.md`.

The diagnostic token observer exited before hostname registration on both CPUs:
`mkdir() "/var/cache/nginx/fastcgi_temp" failed (2: No such file or directory)`.
Consequently `d09-token` readiness failed name resolution, ordinary Trino never
started, and the enforcing setup later failed because the observer directory
already existed. Renewal observations and recovery capture then had no retained
Trino instances. **No token-endpoint timeline, Trino refresh behavior, credential-
fetch refusal code, fresh-session recovery or restart recovery was verified by
this dispatch.** Empty observer/refusal lists are not evidence of no refusals.
This fixture failure does not revise the preceding run's enforcing renewal PASS
or ordinary post-outage HTTP 400; those remain historical observations.

The `d09_diagnostic` boolean defaults to false. Diagnostic mode alone changes
catalog access logging, enables the token observer and requests recovery probes
strictly after ordinary acceptance gates. It forwards Authorization/body without
rewriting or logging them and verifies upstream TLS. The extra hop would change
outage failures to distinguishable proxy 502 responses if it were running, so
this mode is not replacement qualification. No assertion, owner source, required
Integration path or image pin changed. No corrective fixture/authz/engine code
was applied after inspecting this result; owner decision is pending.

Local validation passed 90 unit tests, lint, formatting, workflow security lint,
YAML/XML/LF checks. These did not catch the observer runtime startup fault.
[Required Integration at the diagnostic source head](https://github.com/datopsis/lakehouse-integration/actions/runs/47090112626)
passed both native CPUs. All image/runtime work remained in Actions.

## Combined dispatch: exact refusal code and post-refresh Trino results

**One combined dispatch completed. The enforcing Trino renewal control passes
on both native CPUs; the ordinary instance after the real Rauthy outage still
fails. The overall on-demand profile remains RED.** All eight broker cases and
strict image provenance passed again. No assertion was weakened, no authz/engine
source was changed, and there was no second dispatch or runtime rerun.

[Run 47070818390](https://github.com/datopsis/lakehouse-integration/actions/runs/47070818390)
tested integration `62d9b1b82de01c15acb110109fbe1b55abd0c990` with coordinator-approved
authz PR #19 `46ddafe3e13ecf9b9a2f384818b0bee13f899832`.
Native [amd64](https://github.com/datopsis/lakehouse-integration/actions/runs/47070818390/job/144129480328)
and [arm64](https://github.com/datopsis/lakehouse-integration/actions/runs/47070818390/job/144129480728)
used the same complete profile. [Sanitized combined evidence](phase-d-d09-combined-native.json)
retains the exact audit results, full post-TTL query responses, Rauthy issuance
events, all case statuses and effective pins/provenance. Subsequent commits only
record evidence; they do not change the tested runtime.

| Observation | amd64 | arm64 |
| --- | --- | --- |
| Sail pre-admission refusal, both teams / both tables | `path_encoding_ambiguous` | `path_encoding_ambiguous` |
| Ordinary retained Trino after outage, actual TTL 900 s | FAIL at age 1561.164 s | FAIL at age 1562.660 s |
| Ordinary post-TTL query response | `ICEBERG_CATALOG_ERROR`, OAuth credential fetch HTTP 400 | Same |
| Ordinary later Rauthy CC issuance | None observed; gate FAIL | None observed; gate FAIL |
| Enforcing retained Trino, actual TTL 900 s | PASS, count `[[2]]` at age 939.824 s | PASS, count `[[2]]` at age 944.219 s |
| Enforcing Rauthy `client_credentials` renewal | Age 809.741 s | Age 809.795 s |
| Enforcing automatic token-exchange refusal/400 check | PASS, none | PASS, none |
| Ordinary D3 measurements | FAIL, 0/8; all 8 sanitized bodies retained | Same |
| All eight broker cases | PASS | PASS |

Sail's exact `result.refusal_code` is `path_encoding_ambiguous` for `d1.a` and
`d1.people`, team A and B, both with fresh unexpired tokens and in the later
replacement window. The audit rows remain `principal=unauthenticated`,
`reason=catalog_request_refused`, `decision=false`. This identifies the path
encoding check at the gateway before verified-principal admission. It does not
identify the precise escaped request bytes; no request-path normalization or
other workaround was attempted. SeaweedFS audit shows no requests in those
windows. `RUST_LOG=sail_catalog_iceberg=debug` remained set and emitted no debug
lines. Sail table/storage consumption remains BLOCKED.

Both Trino instances had
`iceberg.rest-catalog.oauth2.token-exchange-enabled=false` on every generated
Iceberg REST catalog. The enforcing instance retained its engine process and
catalog session, successfully renewed via Rauthy's `client_credentials` flow,
and returned exact rows strictly after the original token's 900 s lifetime.
Its checked server-log window had no token-exchange refusal/400.

The ordinary instance remained alive across the real Rauthy outage. Its
post-TTL query failed with `ICEBERG_CATALOG_ERROR` / `Failed to load view 'a'`;
the retained nested cause is HTTP 400 from `OAuth2Util.fetchToken` through
`AuthSession.fromCredential` / `newSessionFromCredential`. The event API shows
only its initial `trino-catalog (client_credentials)` issuance, so the renewal
gate also fails its bounded read-only event poll. The SQL error response was
saved before that poll and is available in `trino_renewal["0"].query_response`.
No ordinary-engine restart was used to turn this control green.

All eight failed ordinary measurement responses are retained under
`measurement_errors` in the native artifact's `results.json`; their sanitized
nested causes are no longer discarded. Artifact inspection found no Rauthy
token-exchange flow-refusal lines across the run on either CPU. That inspection
is distinguished from the ordinary automatic log check, which was not reached
after the missing-renewal timeout. Further upstream investigation is stored only
in the owner's private `d09-upstream.md`; no upstream post or fix was made.

The new renewal observations read actual TTL and persisted `TokenIssued` events
from Rauthy's verified TLS client/events APIs. Only the fixture supervisor key
has the additional `Clients/read` and `Events/read` access. Broker and gateway
credentials, TLS/mTLS, grants, expiry assertions and the failing measurement gate
remain unchanged. No token-body/header tracing or supervisor catalog-token
issuance was added. The separate human ingress fixture JWT is refreshed for the
short query, so the control isolates catalog renewal from stale human login.

### T13/main follow-up (outside this PR)

The shared authenticated T13 builder in `integration/auth_trino.py` omits this
setting, as do the existing D1/D2/D3 callers. The pinned Trino 484 configuration
dump shows the effective default is `true`. It does not already use D09's
explicit `false` setting. A separate follow-up should review applying this
setting and the post-TTL grant evidence to that shared authenticated fixture;
the remaining ordinary post-outage failure is not waived by the healthy-instance
renewal success.

The required unauthenticated fixture's
`integration/trino/catalog/iceberg.properties` also has no explicit setting,
but uses `iceberg.rest-catalog.security=NONE` and static fixture storage keys;
it does not exercise this OAuth renewal path. Neither that file, the shared
T13 builder, `images.lock.json`, nor the required Integration workflow changed.
[Required Integration at the tested code head](https://github.com/datopsis/lakehouse-integration/actions/runs/47070830631)
passed both native CPUs. Local validation passed 87 unit tests, lint, formatting,
workflow security lint, YAML safe loading and LF checks. No runtime, image or
scanner work ran locally.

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

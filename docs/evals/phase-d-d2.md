# Phase D2: catalog gateway qualification

## Native qualification — 2026-11-30

**All seven real D2 cases passed on native amd64 and arm64.** The complete
[evidence summary](phase-d-d2-native.json) contains the extracted measurements
and fixed status fields only; no credentials or tokens.

- [Real D2 run 46404444010](https://github.com/datopsis/lakehouse-integration/actions/runs/46404444010):
  integration `52a9d714daaa6f8671c599ab77ecb0d1b8a6b794`, exact authz
  `3ca5532aa7087c4c1f98eed1a1eefbdf223c23d1`.
- [Source run 46395346433](https://github.com/datopsis/datopsis-authz/actions/runs/46395346433):
  the same authz source, both native CPUs. Hardened images/inventories/TLS,
  C1-C8, S2, S3, all **35 serve adversarial cases**, and all **11 slice 4c engine
  cases passed**. D2 contracts include zero management calls, original caller
  JWT, obsolete-setting startup refusal, exact query/region checks, audit and
  dependency outages, unhealthy clocks and concurrent classification changes.
  These catalog/STS mocks remain separate from real D2 evidence.
- Required Integration at `f08491e` passed both CPUs in run 46386267656;
  subsequent Integration checks keep their actual per-head provenance.

| Real D2 secure behavior | amd64 | arm64 |
| --- | --- | --- |
| D04 private catalog listener: PyIceberg, Sail-a, Sail-b, Trino refused before HTTP/JWT; no published listener; real Trino/PyIceberg controls | PASS | PASS |
| D04 all 11 issuance inventory routes, four delegation variants; protected direct and unqualified Trino keyless; register refused | PASS | PASS |
| D05 real expiry and tampered token/policy refusal, fresh control | PASS | PASS |
| D06 refresh grant/live-group revocation with old JWT | PASS | PASS |
| D06 restrict-first pending/draining/effective and old credential expiry | PASS | PASS |
| Cache/contention measurements, both modes at 1/8/32 | PASS | PASS |
| Operator profile before/after; live 3600 s drift refused; 900 s restored control; gateway has no operator credential | PASS | PASS |

| Bound | amd64 | arm64 |
| --- | ---: | ---: |
| Grant revocation to new-issuance refusal (s) | 0.04466 | 0.04557 |
| Live-group revocation to refusal (s) | 0.34902 | 0.35188 |
| Measured old-credential residual (s) | 905.624 | 905.515 |
| Pairwise measured clock bound at expiry (ms) | 131.110 | 132.640 |

The residual is the observed refusal after waiting at the actual credential
expiry plus the clock allowance, not a continuous measurement of the exact last
accepted storage request. It is below the ~910 s acceptance bound.

### Cache and singleton-path contention

Workload alternates two principals with the same table permission. Samples per
cell are 8/16/64 attempts at concurrency 1/8/32. Latencies include **all attempts,
including refusals**; throughput counts successful issuances. The measurements
cover the whole gateway path, not isolated row-lock hold time. Warm-cache STS
counts exclude the explicit warm-up. Cache-off creates fresh sessions per
issuance; it does not implement issuer B or promise a persistent per-user session.

**amd64**

| Cache | Concurrent | Success/attempts | Issued/s | p95 ms | Max ms | STS calls | STS/s | Sessions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| on | 1 | 8/8 | 8.75 | 241.0 | 241.0 | 0 | 0.00 | 1 |
| on | 8 | 16/16 | 12.83 | 698.7 | 698.7 | 0 | 0.00 | 1 |
| on | 32 | 59/64 | 15.12 | 2306.2 | 2365.2 | 0 | 0.00 | 1 |
| off | 1 | 8/8 | 8.99 | 141.7 | 141.7 | 8 | 8.99 | 8 |
| off | 8 | 16/16 | 15.44 | 487.7 | 487.7 | 16 | 15.44 | 16 |
| off | 32 | 64/64 | 16.97 | 1897.6 | 1937.7 | 64 | 16.97 | 64 |

**arm64**

| Cache | Concurrent | Success/attempts | Issued/s | p95 ms | Max ms | STS calls | STS/s | Sessions |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| on | 1 | 8/8 | 9.58 | 119.5 | 119.5 | 0 | 0.00 | 1 |
| on | 8 | 16/16 | 14.87 | 650.5 | 650.5 | 0 | 0.00 | 1 |
| on | 32 | 64/64 | 15.88 | 2073.9 | 2176.2 | 0 | 0.00 | 1 |
| off | 1 | 8/8 | 8.30 | 136.0 | 136.0 | 8 | 8.30 | 8 |
| off | 8 | 16/16 | 15.66 | 558.4 | 558.4 | 16 | 15.66 | 16 |
| off | 32 | 64/64 | 16.11 | 2006.0 | 2076.6 | 64 | 16.11 | 64 |

Cache-on retained one shared session and made zero STS calls during each
measured cell. Cache-off made one STS call per attempt and produced 8/16/64
distinct sessions. Small samples and shared CI resources do not establish
production capacity or a statistically stable percentile.

**Contention limitation reported to the coordinator before any redesign:**
amd64 cache-on at concurrency 32 refused 5/64 requests without credentials,
with fixed `issuance_failed` diagnostics; the exact subcause is not localized by
that code. All other cells had zero refusals. Maximum observed latency was
2.365 s, below 5 s, but revocation was measured separately from these load cells.
This does **not** prove R <=5 s during concurrent saturation or larger loads.
No serialization redesign or weakened freshness/security assertion was applied.

### Gates and remaining scope

Security gates remain honestly **RED**, without exemptions, on inherited
quick-xml 0.40.1 (RUSTSEC-2026-0194/0195), libsqlite3-sys 0.37.0
(RUSTSEC-2026-0459, shipped Lakekeeper), and thrift 0.23.0
(CVE-2026-82458, Lakekeeper Grype/UBI). Parquet's finding is absent after the
approved seven-package 58.4.2 patch; the lint advisory inventory is unchanged.
Lint passes the exact lock verifier and 38 Python tests, but blocks on quick-xml.
The native aggregate/required test therefore stays red despite passing secure
behavior. No source or required-check result is represented as wholly green.

Qualification does not authorize main vending cutover. Protected Trino bypass
isolation and Sail credential consumption remain D3; issuer B, token broker,
production gateway/Rauthy HA, multi-host production clock operations, extended
load qualification, and the separate local Claude review are not verified here.
The operator check is deploy/scheduled drift detection with alerts, not continuous
attestation or a <=5 s profile-drift guarantee. Gateway outage is catalog outage;
HA is a production prerequisite. Diagrams in both PRs include the gateway and
operator boundary. Only sanitized Actions reports/logs were downloaded; all
image builds, native runtimes and security scans ran in Actions.

## Earlier qualification attempts

The following history records failed/blocked attempts at their original pins;
its pending statements describe those attempts and are superseded by the native
qualification above.

Initial status: **not yet qualified; native evidence required**. Separate on-demand
`phase-d2` profile in the existing T13 workflow; schedules still run T13 and
required Integration remains unchanged. Test-only pins live in
`phase-d2.pins.json`, overriding only SeaweedFS 4.55 and datopsis-authz. Every
image still requires exact revision/lock/CPU provenance; no exception or release
claim. The gateway PR is stacked on datopsis-authz #12.

D1's trusted supervisor first creates the isolated warehouse and fixture data.
D2 then redirects the catalog TLS proxy exclusively to authz's catalog-gateway;
Lakekeeper's API/metrics remain loopback and its TLS listener additionally requires
a certificate from the dedicated gateway CA. No client engine gets that key/cert.
The gateway has only runtime database privileges; migrations stay owner-only.
[Qualification topology](../diagrams/catalog-gateway.svg).

D04 enumerates all pinned issuance routes and delegation variants and checks
protected/denied clients. Direct-to-Lakekeeper connection attempts originate in
the actual PyIceberg host, Sail-a, Sail-b and Trino network namespaces and must
fail before HTTP/authz. Inspect verifies loopback listeners and no published
catalog ports. Sail runs without static S3 keys; credential use is D3 and is not
claimed here. Trino's protected-table exception remains unqualified pending D3.

D05 waits on an actual 900 s cache-disabled STS session, verifies storage refusal
after expiry and a fresh credential as valid control. D06 reauthorizes refresh
with old tokens after grant/live-group revocation within five seconds, checks
restrict-first pending/draining/effective state and records the residual bound.
Required authz native contracts separately test forged identities, tampering,
dependency/audit failures, missing/stale/out-of-bound signed clock observations
and classification races with a real gateway/serve/PostgreSQL and mocked catalog.
Those contracts do not count as real storage/engine evidence.

Clock qualification: verify common kernel boot ID and time namespace, then
measure each service's realtime clock against the runner clock on every signed
observation, bounding transport uncertainty. The supervisor atomically publishes
RS256 evidence with <=3 s validity and four <=2 s old observations; collection
failure never refreshes old evidence. Production uses the private chrony/SSH
collector documented in authz's CATALOG-GATEWAY.md, not synthetic healthy values.

A private verified TLS relay counts actual STS endpoint calls. Cache on/off runs
use two principals with the same table permission and identical workloads at
concurrency 1, 8 and 32. Evidence reports sample count, successes/refusals,
issuances/second, p50/p95/max latency, distinct session count and actual STS calls
per load/second, separately on each native CPU. Cache-off is a fresh session per
issuance, not implementation B. No numbers are estimated. Any contention that
threatens R <=5 s must be reported before redesigning the serialization protocol.

The gateway adds a single point of catalog failure. Production requires gateway
HA, like Rauthy HA; fail-closed outage behavior is intentional. There is no main
vending cutover, token broker, B issuer or D3 engine bypass qualification here.

Native results, measured numbers, run links and limits will be appended after
Actions completes. Blocked cases never count as passing.

First qualification attempt, [run 46353926724](https://github.com/datopsis/lakehouse-integration/actions/runs/46353926724),
used authz `2223cfd03745db8775e0ef4957cbe0d5f47d6ddd`. Both native CPUs passed
exact image provenance, authenticated service setup and fixture seeding, then
failed the initial successful issuance control: metadata was returned without
credentials. All six D2 cases remain blocked; no throughput or latency results
were reached. The retained stored profile shows Lakekeeper canonicalizes the
storage endpoint to `https://s3:8333/`, while the initial gateway fixture pinned
`https://s3:8333`. The fixture now pins the exact stored endpoint after asserting
it denotes the intended service. The gateway's strict comparisons remain intact;
this correction requires another native run before qualification can be claimed.

Requalification pins authz `93347a669c4cf27e64ccb1f610757bbda151dffa`,
including the approved Parquet/required Arrow 58.4.2 patch and exact three-table
injection schema control. The endpoint correction is included in this attempt.
Native real-storage/engine/network and measurement results remain unverified.

[Second attempt 46362662167](https://github.com/datopsis/lakehouse-integration/actions/runs/46362662167)
passed both native builds/provenance but still failed the initial issuance valid
control on both CPUs after the endpoint fix. The endpoint correction alone did
not resolve the refusal. All six cases and all performance measurements remain
blocked. Required Integration run 46362580917 passed. The next test pin is authz
`00d32ba84e7f962d91a82877769026895e8098ce`, adding fixed allowlisted refusal
codes to audit and code-only service logs. The fixture also retains measured
clock observations and aggregate STS call count if the initial control fails.
No arbitrary upstream errors, responses, credentials or tokens are logged.

Diagnostic run 46366763505 confirms `credential_policy` refusals on both CPUs
(109 amd64 / 111 arm64 observations), with healthy measured pairwise clock bounds
of 133.652 / 100.408 ms. D1 native run 46323576530 retains the cause: bound
`spol` fields serialize every Action/Resource as arrays, whereas the Lakekeeper
input template uses scalar singleton fields. The previous exact comparison
expected the template representation. Authz `f3c6777487a03e3191c0c0219a70cb53132aee09`
now requires the observed bound array form, preserving exact equality, actions,
roots, conditions and statement inventory. Its independent sanitized D1 policy
control rejects extra actions/resources and removed prefix conditions. This pin
needs native requalification; no real D2 case or performance result passes yet.

[Run 46372042625](https://github.com/datopsis/lakehouse-integration/actions/runs/46372042625)
succeeded at its initial gateway issuance control on both native CPUs after the
bound-policy fix. The required listener case then failed during Trino config
bootstrap, before network refusal assertions. The pinned Lakekeeper config API
resolves a warehouse name, while the gateway had supplied a UUID as that name.
The next source pin `bf9fd97b9d6b281f3f822f0d04f4c32d56fc9b5b` resolves
the trusted canonical project/name through management, verifies UUID identity,
encodes one query parameter and requires the sanitized prefix to match exactly.
The original caller still authorizes the upstream request; no caller query
values or credential-bearing config fields are relayed. All six D2 cases and
performance metrics remain unqualified pending the new native run.

The coordinator replaced config management discovery with a static reviewed
project/name/warehouse-UUID triple. Authz `a6deb3df8b714245e49751109960ede7f4ad00e0`
and this fixture use that triple plus owned root. Config does zero management
calls, forwards the original JWT byte-identical, and refuses an upstream rename
or a wrong returned prefix with fixed audit codes. Native contracts cover
management unavailability independence and both negative cases. Provider A's
existing operator-token profile inspection remains an explicit qualification
gap; response-only replacement cannot directly observe requested duration or
STS endpoint. The mapping is reported to the coordinator before removing that
guard or adding broader metadata permission. No new real-profile dispatch is
made while the credential-policy decision is pending.

## Approved profile-check split and next qualification

The coordinator approved removing the gateway's management credential entirely.
Authz `87084384a9b315f4c739156d270eda78abf10a0e` has no management URL, token
file or preflight; every response must satisfy actual total lifetime <=900 s,
exact policy, endpoint/region/path-style and warehouse bindings, and a strict
known temporary-credential envelope. Unknown/signing/static alternatives deny.
Requested validity, STS endpoint and complete stored profile are checked by the
separate operator `check-profile` command with its own token file and client
certificate, neither mounted in the gateway or engines. The native profile runs
it before/after D2, changes live validity to 3600 s and requires the drift code,
then restores the original 900 s profile and requires a valid control. This adds
`D2_operator_profile_checks` as a seventh required on-demand case. The production
command runs at deploy and on a schedule with alerts; it is not continuous
profile attestation. Actual credential lifetime still bounds residual exposure.

D1's optional D2 callback receives the existing fixture-only storage credential
in memory solely for the isolated profile drift/restore; the default D1 path is
unchanged. Updates use only the generated nonempty warehouse UUID in the private
namespace, no delete request, and credentials go through stdin, never argv or
evidence. The gateway has neither operator-token nor operator-certificate mounts.

The prior amd64 run 46376751846 passed issuance/config bootstrap then failed
Trino's missing-view probe: a known upstream 404 was mapped to forbidden. The
new authz pin preserves only the status and constructs a fixed keyless Iceberg
404 after durable audit; upstream error bytes are discarded. Unknown routes
and config rename remain refused. A credential-canary negative contract covers
this error path. Real D2 cases, operator checks and all performance measurements
remain unverified until the new native qualification completes.

## Pinned table-config alias and obsolete credential startup refusal

Run 46381828124 amd64 failed the initial issuance control with fixed code
`unknown_credential_config` (115 refusals); all seven D2 cases remained blocked,
with no cache/contention numbers. The measured pairwise clock bound was
111.014 ms and aggregate STS calls were 5. Pinned Lakekeeper emits a top-level
`region` alias in table config, outside its credential entries. Authz
`5e5c8ff436f13825d431d0686a52c4472f3d47a7` explicitly checks that alias equals
`s3.region`, retaining the strict credential-entry allowlist. It also refuses
startup when the obsolete `CATALOG_MANAGEMENT_TOKEN_FILE` is set, even empty,
and adds native secure-behavior contracts. The fixture now also rejects
operator-directory parents and individual token/key file binds in the gateway
mount inventory. Updated native qualification remains pending; prior runs are
left intact and their evidence retains its actual source pin.

## Exact Iceberg snapshot selector compatibility

Run 46386610319 at `f08491e` / authz `5e5c8ff` cleared initial credential
issuance on both CPUs, then failed Trino table loading inside
`D04_private_catalog_listener`, before the actual listener/network assertions.
All later cases and measurements remained blocked. The gateway rejected every
non-config query; Trino 484 pins Iceberg 1.12.0, whose REST table loader always
sends `snapshots=all` or `snapshots=refs`. The updated authz pin
`3ca5532aa7087c4c1f98eed1a1eefbdf223c23d1` admits only these exact single
selectors on load-table, normalizing both to the gateway's complete metadata
load. Caller queries are never forwarded. Unknown/duplicate/encoded/extra-key
selectors and selectors on other routes are refused, with unchanged credential
identity/classification/scope/lifetime enforcement and native negative controls.
Required Integration run 46386267656 passed on both CPUs at `f08491e`;
this is separate from real D2 acceptance. Renewed real native acceptance and
all cache/contention measurements remain pending.

## Fixture callback preservation

Run 46395400388 on both CPUs at `db01b52` / authz `3ca5532` passed the initial gateway
issuance and real Trino read controls, then failed before the PyIceberg control
because the fixture's certificate-directory local variable `client` had
shadowed the supplied PyIceberg callback (`PosixPath object is not callable`).
The directory variable is renamed `gateway_client_directory`; the callback and
every read/network/credential assertion are unchanged. The listener case has
not passed, and later cases and measurements remain blocked in that attempt.
The updated fixture continues to pin the exact same authz source; no source
change or unchanged source-native rerun is needed for this fixture fix.


Native source run 46386192746 at prior authz `5e5c8ff` completed both CPUs:
C1-C8, S2, S3, all 34 serve adversarial cases (including the startup guard and
D2 mocked-catalog contracts), and all 11 slice 4c engine cases passed. Shipped
Parquet is clear; only inherited quick-xml/SQLite RustSec and thrift UBI blockers
remain red. This is regression/contract evidence at that exact source revision,
not real-stack D2 acceptance or final `3ca5532` snapshot-query qualification.

## Private-listener proof and trusted grant setup

Run 46400756629 at `7ce2b70` / authz `3ca5532` passed
`D04_private_catalog_listener` on both native CPUs: PyIceberg, Sail-a, Sail-b and
Trino were refused at TCP/listener level before HTTP/JWT; loopback-only private
listeners and absence of published catalog ports were verified. Real Trino and
scrubbed PyIceberg read controls passed. The next route case failed during
setup because the reused D1 grant callback targeted management through the
public catalog gateway, where that route is intentionally refused (403).

D2 now uses its already-authorized isolated fixture authz admin channel for
these three select-grant setup/restore operations, the same channel used for
classification changes and revocation. It checks the exact expected grant in
the persisted owner snapshot before proceeding. Subjects are restricted to the
two fixture machines, table IDs are canonical UUIDs from the seeded inventory,
and no gateway permission or management route is added. All original route,
credential and revocation assertions remain. Remaining six D2 cases and all
cache/contention measurements still require renewed native evidence.

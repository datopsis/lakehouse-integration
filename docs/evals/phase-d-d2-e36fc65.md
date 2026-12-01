# Phase D2 requalification after G1-G4 and issuance-lock changes

**All seven D2 cases passed on native amd64 and arm64**, including all 12
cache/concurrency cells with **352/352 successful issuances and zero refusals**.
This is one completed corrected qualification, after the coordinator-approved
FIDO precheck repair. No PR was merged or gate exempted.

## Owner decision — 2026-12-01

Per-issue STS sessions, with Lakekeeper's credential cache **OFF**, are the target
configuration. The qualified D2 runs measured both cache modes. The profile's
default and cutover configuration switch in the next slice; runtime configuration
and assertions are unchanged here.

For #31 housekeeping, `origin/main` was merged as a merge commit, bringing in
#32's Rauthy pin. The redundant D2 Rauthy override and its allowlist/unit
expectation were removed; the effective pin remains
`b3351e41a1ff80e562676e4a67010095bf0306c9`. Existing qualification records below
retain their original revisions. No new qualification was dispatched.

## Exact provenance and changes

- [Corrected run 46595491957](https://github.com/datopsis/lakehouse-integration/actions/runs/46595491957),
  integration `098d1fcddd181f7879d225ecf8785dc0967bcaff`.
- Authz `e36fc655c221045e1f4a5bda21f3dea7fb692953`,
  [PR #16](https://github.com/datopsis/datopsis-authz/pull/16), stacked #16 → #15
  → #14. Its unchanged #15 tests passed both CPUs in source run 46579193155,
  as recorded by the owning PR; no source changes or source rerun here.
- D2-only Rauthy `b3351e41a1ff80e562676e4a67010095bf0306c9`, FIDO serial 304.
  The full owner verification and all **72 integration unit tests** passed in
  this run on both CPUs. Exact image provenance and native architecture gates
  also passed. SeaweedFS stays at the same reviewed D2 pin.
- [Comparison baseline 46404444010](https://github.com/datopsis/lakehouse-integration/actions/runs/46404444010):
  integration `52a9d714daaa6f8671c599ab77ecb0d1b8a6b794`, authz `3ca5532`.
  Its [original evidence](phase-d-d2-native.json) is unchanged.
- [Preflight attempt 46595065677](https://github.com/datopsis/lakehouse-integration/actions/runs/46595065677)
  failed before image builds/runtime because `fido.py` read the main pin,
  expired serial 303, instead of the D2 override. The coordinator approved the
  narrow D2-only resolver fix and one corrected dispatch. No further dispatch.

The FIDO precheck now uses `phase_d_build.apply` only for `PROFILE=phase-d2`,
matching build pin selection. A mocked unit covers unset/T13/phase-d1/phase-d2;
using the wrong pin fails the exact checkout identity guard. No crypto, source,
freshness or cache verification guard changed. Main pins, required Integration,
all workflows and phase-d1 behavior are unchanged on this branch. The separate
main Rauthy refresh is coordinator-owned PR #32.

Changed expectations (complete list): the pin-scope unit now accepts the
reviewed Rauthy override **only in D2**; an additional negative proves phase-d1
still refuses it. This scope expansion was explicitly coordinator-approved.
No code/attribution expectations were replaced: this profile had no
`issuance_failed` or `unauthenticated` assertions. Every original runtime
`assert` in `integration/phase_d2.py` remains byte-identical to the baseline.

Observation-only per-cell audit snapshots run before/after the timed interval
on the existing isolated fixture database admin channel. They retain only
principal, fixed code/reason and count; no credentials, tokens or error text.
Workload, sample counts, success criteria and all other assertions are unchanged.

## Secure behavior results

| Case | amd64 | arm64 |
| --- | --- | --- |
| D04_private_catalog_listener, all four client networks/identities and no published listener; real Trino/PyIceberg controls | PASS | PASS |
| D04_all_routes, all 11 inventory routes and four delegation modes | PASS | PASS |
| D05_storage_expiry, real expired/tampered credential refusals and fresh control | PASS | PASS |
| D06_refresh_revocation, old-token grant and live-group revocation | PASS | PASS |
| D06_restrict_first, honest drain state through effective | PASS | PASS |
| D2_cache_and_contention, cache on/off × 1/8/32 | PASS | PASS |
| D2_operator_profile_checks, before/after, live 3600 s drift refusal and restored 900 s | PASS | PASS |

## Full 12-cell comparison

Values are **new (baseline run 46404444010)**. Latencies cover all attempts; rates count successful issuances.

| CPU | Cache | Concurrent | Success/attempts | Issued/s | p95/max ms | STS calls | New refusal codes |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| amd64 | on | 1 | 8/8 (8/8) | 8.33 (8.75) | 154.3/154.3 (241.0/241.0) | 0 (0) | none |
| amd64 | on | 8 | 16/16 (16/16) | 13.55 (12.83) | 748.5/748.5 (698.7/698.7) | 0 (0) | none |
| amd64 | on | 32 | 64/64 (59/64) | 14.89 (15.12) | 2278.6/2348.9 (2306.2/2365.2) | 0 (0) | none |
| amd64 | off | 1 | 8/8 (8/8) | 8.19 (8.99) | 171.0/171.0 (141.7/141.7) | 8 (8) | none |
| amd64 | off | 8 | 16/16 (16/16) | 13.41 (15.44) | 657.7/657.7 (487.7/487.7) | 16 (16) | none |
| amd64 | off | 32 | 64/64 (64/64) | 14.39 (16.97) | 2375.8/2484.8 (1897.6/1937.7) | 64 (64) | none |
| arm64 | on | 1 | 8/8 (8/8) | 9.72 (9.58) | 132.4/132.4 (119.5/119.5) | 0 (0) | none |
| arm64 | on | 8 | 16/16 (16/16) | 18.43 (14.87) | 587.2/587.2 (650.5/650.5) | 0 (0) | none |
| arm64 | on | 32 | 64/64 (64/64) | 19.54 (15.88) | 1676.7/1731.5 (2073.9/2176.2) | 0 (0) | none |
| arm64 | off | 1 | 8/8 (8/8) | 8.66 (8.30) | 141.5/141.5 (136.0/136.0) | 8 (8) | none |
| arm64 | off | 8 | 16/16 (16/16) | 19.03 (15.66) | 439.0/439.0 (558.4/558.4) | 16 (16) | none |
| arm64 | off | 32 | 64/64 (64/64) | 19.05 (16.11) | 1738.7/1792.3 (2006.0/2076.6) | 64 (64) | none |

Cache-on is warm shared table+permission sessions; it retained one session and
made zero STS calls in each measured cell. Cache-off made one STS call per
attempt, with 8/16/64 fresh sessions. It is not persistent per-user session
isolation or issuer B. Warm-up STS calls are outside the measured cells.

All new cells returned credentials successfully. Baseline amd64 cache-on 32
had 5/64 refusals with `issuance_failed`; now it has 0/64. Every other baseline
cell also had zero refusals. No new issuance-refusal code occurred in a measured
cell. Whole-run expected functional-denial codes were `protected_direct_table`
(18) and `team_membership` (1) on each CPU.

The raw `refusal_audit` snapshots also capture ordinary `cedar_default_deny`
policy-probe decisions along successful read paths: 24/48/192 per cell at
1/8/32 concurrency. These are **not failed credential issuances** and have no
issuance-refusal code. They are attributed to `oidc~d1-reader`/`oidc~d1-peer`,
with no `unauthenticated` row in the captured cells. No
`catalog_issuance_refused`/`catalog_request_refused` row occurred there. The
[extracted evidence](phase-d-d2-e36fc65-native.json) preserves these observations
rather than silently treating them as credential refusals. This profile does
not inject post-acquisition faults; specific G3 codes and the G2 fault/flood
attribution controls remain the unchanged owning #15/#16 tests.

## Revocation and residual window

Values are new (baseline), seconds; both revocation checks reused old JWTs.

| CPU | Grant → refusal | Live group → refusal | Observed old-credential residual |
| --- | ---: | ---: | ---: |
| amd64 | 0.04695 (0.04466) | 0.37813 (0.34902) | 905.766 (905.624) |
| arm64 | 0.04529 (0.04557) | 0.35328 (0.35188) | 905.156 (905.515) |

All observed revocations meet R <=5 s and both residual observations remain
below ~910 s. Residual means refusal observed after waiting at the actual
expiry plus the clock allowance, not continuous sampling of the last accepted
request. Expiry-time pairwise clock bounds were 183.756 ms (amd64) and
131.594 ms (arm64), from signed observations on the CI shared kernel.

## Interpretation and limits

The five observed load refusals disappeared in this run; throughput is mixed.
At 32-way concurrency arm64 cache-on/off issued/s rose 23.0%/18.3%, with p95
falling 19.1%/13.3%. amd64 cache-on throughput fell 1.6% despite serving all
64 requests, while cache-off throughput fell 15.2% and p95 rose 25.2%.
Maximum latency across the new cells is 2.485 s (previous 2.365 s).
No overall speedup is claimed. These are single CI runs with 8/16/64 attempts
per cell, not controlled hardware comparisons, production capacity, or stable
percentiles. End-to-end timing does not isolate row-lock hold time.

Revocation was measured separately from load; R under concurrent saturation
or larger workloads is not established. No redesign or assertion weakening
was applied after these measurements. HA, multi-host production clock behavior,
D3 protected-Trino/Sail isolation, B and token broker remain outside this task.
The inherited owning-source security gates remain red without exemption; the
green D2 workflow does not claim release approval. No local image builds,
artifact-input acquisition, scanners or runtime tests were run. Only sanitized
Actions evidence was downloaded. Subsequent documentation-only heads must not
be relabeled as the qualified runtime revision.

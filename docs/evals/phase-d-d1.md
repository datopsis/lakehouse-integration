# Phase D slice D1: STS vending compatibility and boundaries

Status: **branch-only qualification; owner check-in required before D2.**
Plan: [PHASE-D-PLAN.md](../PHASE-D-PLAN.md) (PR #29, owner decisions section 9).
Scope is catalog credential vending through SeaweedFS STS only. Nothing on main
switches to vending: `images.lock.json`, the required `Integration` job, nightly
T13 and the static-key main path are unchanged.

## How it runs

| Item | Value |
| --- | --- |
| Trigger | `gh workflow run t13.yml --ref <branch> -f profile=phase-d1` (on demand only; schedules run `t13`; never `pull_request`) |
| Jobs | The existing `T13 (amd64)` / `T13 (arm64)` native jobs and their `T13` aggregate; identical assertions, no emulation |
| Pins | `images.lock.json` plus the one-line, test-only override [`phase-d1.pins.json`](../../phase-d1.pins.json), applied by `integration/phase_d_build.py` |
| Gates | Same owner build scripts and the same strict provenance gate against the overridden exact SHA; no label, lock or cache exceptions |
| Harness | `integration/phase_d1.py` (supervisor), `integration/phase_d1_client.py` (real PyIceberg in a scrubbed process) |
| Evidence | Artifact `phase-d1-<arch>-<run>-<attempt>`: `reports/t13/phase-d1/results.json`, build/provenance logs, effective pins |

Pins: `seaweedfs-ubi` **`a4d465832872ef47e29e58d6bcda54ff751007c8`**, the
coordinator's D1 test pin: unmerged, held STS PR #80 on SeaweedFS 4.55 (release
commit `a98c9e27185c`; its own STS suite reported 81/81 on both CPUs). Branch-only. Lakekeeper, datopsis-authz (and its Lakekeeper
build at upstream `a8e013b30e99`, Lakekeeper 0.13.9), Trino `b7e97fe` (484) and
Rauthy stay at their main pins. The override file only accepts `seaweedfs-ubi`,
a full 40-hex SHA that differs from main (unit-tested). This is the unmerged
Trino test-pin pattern: it implies no security qualification or release.

The profile reuses the authenticated T13 stack (Rauthy OIDC, datopsis-authz,
Lakekeeper over verified TLS, SeaweedFS role mTLS) with three additions: a
non-admin Lakekeeper vendor identity (`Read/Write/List/Tagging:d1-lake`), a
role `lakekeeper-vended` whose ceiling is the `phase-d/` prefix (plus the
disjoint `phase-d-short/` prefix used only by the below-minimum negative) and
whose trust names only that identity, and `-iam.readOnly=true`. The STS warehouse
lives in its own bucket `d1-lake`: Lakekeeper rejects overlapping storage profiles
and the T13 baseline warehouse owns the whole `warehouse` bucket, which D02 uses
as "another bucket". The fixture's
admin key is used **only by the supervisor** for object ground truth.

## Inventory (source, at the pinned commits)

Links are permalinks; facts below are read from source unless marked runtime.

### Lakekeeper storage profile for SeaweedFS STS

Validated profile (`storage_profile()` in the harness):
`flavor=s3-compat`, `sts-enabled=true`, explicit HTTPS `sts-endpoint`,
`sts-role-arn`, `sts-token-validity-seconds=900`, `remote-signing-enabled=false`,
`sts-session-policy-principal` unset, `path-style-access=true`, `key-prefix`.

- Fields and defaults: [`S3Profile`](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/s3.rs#L68-L180).
  `sts-token-validity-seconds` **defaults to 3600** (`fn_3600`), and
  `remote-signing-enabled` **defaults to true**: both must be set explicitly.
  `sts-endpoint` falls back to `endpoint` when unset.
- Warehouse creation validates vending: it issues a session for a `vended-test`
  sub-location, writes/deletes there and requires that the parent is not
  writable ([`validate_vended_credentials_access`](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/mod.rs#L631-L735)).
  A below-minimum validity therefore fails at creation (runtime check below).
- AssumeRole call: `RoleSessionName=lakekeeper-sts`, `DurationSeconds` from the
  profile, the session policy, optional external ID/tags; SDK signed by the
  vendor key ([`assume_role_with_sts`](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/s3.rs#L785-L899)).

### The session policy Lakekeeper sends

[`get_sts_policy_string`](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/s3.rs#L1012-L1084)
with [`permission_to_actions`](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/s3.rs#L958-L985),
for table key `K` = the table location's key (table root, not the metadata file):

```json
{"Version": "2012-10-17", "Statement": [
  {"Sid": "TableAccess", "Effect": "Allow", "Action": ["<actions>"],
   "Resource": "arn:aws:s3:::d1-lake/K/*"},
  {"Sid": "ListBucketForFolder", "Effect": "Allow", "Action": "s3:ListBucket",
   "Resource": "arn:aws:s3:::d1-lake",
   "Condition": {"StringLike": {"s3:prefix": "K/*"}}},
  {"Sid": "GetBucketLocation", "Effect": "Allow", "Action": "s3:GetBucketLocation",
   "Resource": "arn:aws:s3:::d1-lake"}]}
```

- `Read`: `s3:GetObject`, `s3:GetObjectVersion`.
- `ReadWriteDelete` (what every write path uses): those plus `s3:PutObject`,
  `s3:DeleteObject`, `s3:AbortMultipartUpload`, `s3:ListMultipartUploadParts`.
  `ReadWrite` (without delete) exists but no table route selects it.
- `K` is IAM-glob-escaped; the trailing `/` prevents prefix-sibling matches.
- The harness asserts this shape against the policy SeaweedFS bound into the
  issued session token when that claim is readable, and records it either way.

### Routes that return storage credentials

Delegation header parsing: [`parse_data_access`](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/api/iceberg/v1/tables.rs#L681-L700).
**No header means "server chooses" and vends** ([default](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/api/iceberg/v1/tables.rs#L626-L630));
only an explicit `client-managed` suppresses. A `remote-signing` request on this
profile falls back to vended credentials ([`generate_table_config`](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/s3.rs#L453-L616)).

| Route | Credentials | Authorization before issuance | Scope chosen | `client-managed` honoured |
| --- | --- | --- | --- | --- |
| `GET /v1/{prefix}/config` | Never (only `s3.delete-enabled`/SSE defaults) | warehouse `get_config` | n/a | n/a |
| `GET .../tables/{t}` (load) | Yes | table `get_metadata` + `read_data` + `write_data` ([interpret](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/server/tables.rs#L1084-L1170)); no `read_data` → metadata **without** credentials ([load](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/server/tables/load_table.rs#L159-L176)) | `write_data` → ReadWriteDelete, else `read_data` → Read | Yes |
| `GET .../tables/{t}/credentials` | Yes | same chain; no `read_data` → 403 ([handler](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/server/tables.rs#L567-L640)) | same | **No**: mapped to "not specified" and vends ([route](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/api/iceberg/v1/tables.rs#L552-L555)) |
| `POST .../tables` (create, incl. stage-create) | Yes | namespace `create_table` only ([create](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/server/tables/create_table.rs#L193-L200)) | **Always ReadWriteDelete** ([config](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/server/tables/create_table.rs#L322-L333)) | Yes |
| `POST .../register` | Yes | namespace `create_table` only | **Always ReadWriteDelete** | **No**: hard-coded "not specified" ([register](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/server/tables.rs#L464-L473)) |
| Views: load/create/commit | Yes, for the view location | view actions | Read (load/create) | Yes |
| Generic tables: load/credentials | Yes | generic-table actions | per action | per route |
| Commit/update table, rename, drop | No | — | — | — |
| Management `GET warehouse` | Never returns the storage secret (runtime-checked) | — | — | — |

Runtime probes in `inventory_routes` record config, load with `client-managed`,
with no header and with `remote-signing`, the credentials endpoint, ungranted
table/credentials denial, and create with each header.

**STS cache.** The key ([`STCCacheKey`](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/cache.rs#L28-L60))
is the `ShortTermCredentialsRequest` (table location, **permission level**
Read/ReadWrite/ReadWriteDelete, warehouse ID, table ID;
[definition](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/mod.rs#L200-L205))
plus xxh3 hashes of the storage profile and of the vendor credential. It contains
**no principal, client or token**. An entry is served for half the session's
remaining lifetime, capped at 1 h
([`credential_serve_window`](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/mod.rs#L158-L163),
[expiry](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/cache.rs#L85-L101)):
with 900 s sessions that is 450 s, so a client receives a session with 450–900 s
left. Capacity 10 000 entries; `LAKEKEEPER__CACHE__STC__ENABLED=false` disables it.
**Different principals with the same permission level on the same table share
one session**; different permission levels never share (key field), which D03b
verifies at runtime in both issuance orders. Runtime evidence: `stc_cache`,
`lifetime`, `D03b`.

Consequences for the D2 design:

- Storage-side audit cannot attribute a request to a user: every principal
  sharing a cached session presents the same temporary access key. Attribution
  must come from Lakekeeper/authz issuance audit (who received which session ID
  fingerprint, when), not from S3 logs.
- Revoking one user cannot rotate a session others share. Authz still denies the
  revoked user's **new** loads and refreshes, but a session already handed to that
  user stays valid until expiry (the accepted ~910 s bound), and is the same
  session other authorized users keep using. Per-user session separation would
  need a cache key including the principal or the cache disabled, at the cost of
  one STS call per load; D2 must choose and measure.

### Can the adapter distinguish direct clients from the trusted Trino connector?

- Lakekeeper calls one batched hook,
  `are_allowed_table_actions_impl`, for the load/credentials chain with the
  verified `RequestMetadata` (actor, OIDC subject). The datopsis adapter forwards
  `(principal = oidc~<sub>, action name, Table:<uuid>)` to `/decide`
  ([adapter](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/crates/lakekeeper-authz/src/lib.rs#L302-L372),
  [check](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/crates/lakekeeper-authz/src/lib.rs#L765-L787)).
  The principal is the token's verified subject, so a direct client
  (`oidc~pyiceberg-service`, Sail team clients) is distinguishable from the
  private connector identity (`oidc~trino-catalog`) without trusting a header.
  The adapter does not see the delegation header.
- `select` grants permit `read_data` and `get_metadata`; `owner` permits all
  ([grant mapping](https://github.com/datopsis/datopsis-authz/blob/42276dd6ad2b6518960acf96a52d1e4f204f958a/crates/authz-core/src/lib.rs#L320-L345)).
  Today nothing makes `read_data` depend on a table classification.

| Route | Suppressible with current hooks? | What D2 needs |
| --- | --- | --- |
| Load table | **Yes**: deny `read_data`/`write_data` for direct principals on `enforcing_engine_only` tables while allowing `get_metadata`; Lakekeeper then returns metadata without credentials | Classification-aware `read_data`/`write_data` decision in datopsis-authz |
| Credentials endpoint | **Yes**: the same decision returns 403 | Same |
| Create / stage-create | **No**: only namespace `create_table` is checked and ReadWriteDelete is always vended | Owning-repo change (lakekeeper-ubi/datopsis-authz build) or deny `create_table` to direct principals where classification would forbid; a new table has no fine-grained rules yet, so D2 must decide default classification |
| Register | **No**: as create, and ignores `client-managed` | Same; or block register for direct principals |
| Views | Not a table-data path; view location credentials are Read | Inventory only; decide in D2 |

D1 therefore finds fine-grained suppression **enforceable on load and
credentials, not on create/register** with the pinned hooks. Enforcement is D2.
D1 grants no fine-grained table to a direct client.

### Engine credential refresh behaviour

| Engine | Uses vended credentials? | Refresh | Fallback risk |
| --- | --- | --- | --- |
| Trino 484 Iceberg REST | Yes with `iceberg.rest-catalog.vended-credentials-enabled=true` | Refreshes through `client.refresh-credentials-endpoint` **5 min before** `s3.session-token-expires-at-ms` ([refresh](https://github.com/trinodb/trino/blob/484/plugin/trino-iceberg/src/main/java/io/trino/plugin/iceberg/catalog/rest/AbstractIcebergRestVendedCredentialsProvider.java), [provider](https://github.com/trinodb/trino/blob/484/plugin/trino-iceberg/src/main/java/io/trino/plugin/iceberg/catalog/rest/S3VendedCredentialsProvider.java)); Lakekeeper emits both properties (runtime: `load_vended`). Provider cache 1 h after write, keyed by user and credential ([factory](https://github.com/trinodb/trino/blob/484/plugin/trino-iceberg/src/main/java/io/trino/plugin/iceberg/catalog/rest/IcebergRestCatalogFileSystemFactory.java)) | Missing vended keys throw instead of falling back; static `s3.aws-*` config would still be the default chain, so D1 removes those lines and the env (asserted) |
| PyIceberg 0.12.0 | Yes; default header is `vended-credentials`; table config/`storage-credentials` override catalog properties ([merge](https://github.com/apache/iceberg-python/blob/pyiceberg-0.12.0/pyiceberg/catalog/rest/__init__.py)) | **No automatic refresh.** `load_credentials()` exists but is never called by FileIO; an explicit reload/new FileIO before expiry is required | Catalog properties, `AWS_*` env, shared files and botocore's provider chain are used when vended keys are absent; D1 runs it scrubbed and asserts the chain resolves nothing |
| Sail 0.7.3 | **No.** Sends `X-Iceberg-Access-Delegation: vended-credentials` ([const](https://github.com/lakehq/sail/blob/v0.7.3/crates/sail-catalog-iceberg/src/provider.rs#L55)) but only hashes returned credentials into a table-session fingerprint ([provider](https://github.com/lakehq/sail/blob/v0.7.3/crates/sail-catalog-iceberg/src/provider.rs#L389-L398)); S3 access comes from static `AWS_*` env (`integration/auth_sail.py`) | None | Bucket-wide static key. **Not run in D1, BLOCKED for D3**, never given a broader key |

## Acceptance tests (each starts BLOCKED)

| ID | Case | Real clients | Assertions |
| --- | --- | --- | --- |
| — | `sts_profile` | SeaweedFS STS, Lakekeeper | Direct AssumeRole with the vendor key: 899 s refused, 900 s returns ≈900 s, 3601 s refused or ≤3600 s, missing role refused. A 899 s Lakekeeper warehouse is refused at creation; the 900 s profile is created and stored as specified; management GET contains no vendor key |
| — | `inventory_routes` | Lakekeeper | Route/header matrix above, STS cache sharing |
| — | `lifetime` | Lakekeeper | First issuance for a fresh table has 885–905 s remaining; token claim lifetime ≤900 s; second principal's result recorded |
| D01 | `D01_pyiceberg` | PyIceberg (scrubbed process) | No `AWS_*`/`S3_*` env, null shared files, botocore chain resolves nothing, catalog config holds no credential; all three temporary fields present; fingerprint ≠ static/vendor keys and = the Lakekeeper-issued session; exact reads `[1,2]`, append, exact `[1,2,3]`, verified by a separate load |
| D01 | `D01_trino` | Trino 484 (OPA, JWT) | Container env has no `AWS_*`/`S3_*`; catalog file has vending on and no static key lines; internal networks only; exact rows `[[1],[2],[3]]` |
| D01 | `D01_trino_write` | — | **BLOCKED**: the pinned authz OPA endpoint permits only read operations, so no Trino write can be attempted |
| D01 | `D01_sail` | — | **BLOCKED**: D3 |
| D02 | `D02` | botocore + PyIceberg FileIO, writer (ReadWriteDelete) table-A session | Table B get/head/put/delete/copy both ways/multipart initiate/upload-part; look-alike siblings (`A-sibling/`, `Ax/`), namespace parent, warehouse root, outside-warehouse key; other bucket get/put/list; listing of all buckets, whole bucket, warehouse prefix, table B, sibling and no-slash prefixes: all 403 `AccessDenied` (bucket list may be empty instead); ground truth unchanged; permitted put/get/copy/multipart/delete inside A pass and are cleaned |
| D03 | `D03` | botocore + PyIceberg, reader (Read) session | get/head/list pass; put new/overwrite, delete, copy, multipart initiate, upload-part, complete, abort, list-parts are 403; ground truth and the admin upload's parts unchanged; PyIceberg reads pass and its append is denied without a new snapshot |
| D03b | `D03b` | botocore, Lakekeeper load and credentials endpoint | Cached sessions never cross operation scope. Table `e`: writer loads first (writes work), then the read-only principal gets a **different** session denied put/delete/copy/multipart initiate with ground truth unchanged. Table `f`: reverse order; the writer's session works, the reader's (before and after) is still denied writes. Reader reload and credentials endpoint never return the writer's session; the bound policy has no write action when readable |
| — | `expiry` | botocore | The `lifetime` session works 60 s before expiry, is refused 15 s after with 403; a fresh session (new fingerprint) works as the valid control |

The job fails if any attempted case is not PASS; BLOCKED rows are reported and
never counted. All credential values are registered for redaction before use;
evidence carries only 16-hex SHA-256 fingerprints of access-key IDs.

## Results

**Every attempted case PASSES with identical assertions on native amd64 and
arm64** in [run 46323576530](https://github.com/datopsis/lakehouse-integration/actions/runs/46323576530)
(commit `272f905`, includes D03b). The previous
[run 46321527200](https://github.com/datopsis/lakehouse-integration/actions/runs/46321527200)
(commit `1513b4b`, before D03b) passed the same cases on both CPUs. Both runs
used `seaweedfs-ubi` `a4d4658` (SeaweedFS 4.55, `a98c9e271`) and passed strict
provenance for all eight images.

| Case | amd64 | arm64 | Exact evidence (identical on both unless noted) |
| --- | --- | --- | --- |
| `sts_profile` | PASS | PASS | Direct AssumeRole: 899 s and 3601 s refused `InvalidParameterValue` "DurationSeconds must be between 900 and 3600 seconds"; 900 s returns 899.1 s; missing role `AccessDenied`. Lakekeeper 899 s warehouse: HTTP 412 wrapping the same STS error. Stored profile as specified, `remote-signing-enabled=false`, `sts-session-policy-principal` absent; management GET has no vendor key |
| `inventory_routes` | PASS | PASS | config: no credential; load `client-managed`: none; load with **no header: credential**; `remote-signing` requested: **vended credential instead**, no signer keys; credentials endpoint and load return the same session with `client.refresh-credentials-endpoint`, `s3.session-token-expires-at-ms`, `expiration-time`; ungranted table and its credentials endpoint 404 with no credential; create `client-managed`: none; create `vended-credentials`: ReadWriteDelete credential. Writer and operator share one cached session; reader and writer do not |
| `lifetime` | PASS | PASS | First issuance 899.5 s remaining; token `exp-iat` = 900 s; a second principal gets the **same** session (899.4/899.5 s left) |
| `D01_pyiceberg` | PASS | PASS | Scrubbed process: no key env, botocore chain `None`, no credential in catalog config; all three temporary fields; client key fingerprint equals the Lakekeeper-issued session and no static/vendor key; reads `[1,2]` → append `3` → `[1,2,3]`, confirmed by a separate load. Session policy bound in the token (`spol`) equals Lakekeeper's ReadWriteDelete shape for table A only |
| `D01_trino` | PASS | PASS | Trino 484, vending on, no `s3.aws-*` lines; container env only `IDP_CLIENT_SECRET, JAVA_HOME, LANG, PATH, TZ`; internal networks only; `SELECT id FROM iceberg.d1.a` = `[[1],[2],[3]]` |
| `D01_trino_write` | BLOCKED | BLOCKED | Pinned authz OPA permits only read operations |
| `D01_sail` | BLOCKED | BLOCKED | D3 |
| `D02` | PASS | PASS | Table B get/put/delete/copy both ways/multipart initiate/upload-part: 403 `AccessDenied` (head: 403); `A-sibling/`, `Ax/`, warehouse root, prefix parent and outside-warehouse keys get/put/delete: 403; other bucket get/put/list: 403; whole bucket, warehouse prefix, table B, sibling and no-slash prefix listing: 403; `ListBuckets`: 200 with **no** buckets; table A list/put/get/copy/multipart/delete permitted and cleaned; 35 ground-truth objects unchanged. PyIceberg FileIO: reads of B/sibling/other bucket `PermissionError: Forbidden`, writes to B/sibling `Access Denied.` |
| `D03` | PASS | PASS | Read session get/head/list pass; put new/overwrite, delete, copy, multipart initiate/upload-part/complete/abort and list-parts 403 `AccessDenied`; admin upload parts unchanged; PyIceberg reads `[1,2,3]` twice, append `PermissionError: Access Denied.`, no new snapshot. Bound policy actions: `GetObject`, `GetObjectVersion` only |
| `D03b` | PASS | PASS | Writer-first (`e`) and reader-first (`f`): distinct sessions; writer put/get/delete work; reader put/delete/copy/multipart initiate 403 before and after the writer's issuance; reader reload and credentials endpoint never return the writer's session; reader policy actions `GetBucketLocation, GetObject, GetObjectVersion, ListBucket` |
| `expiry` | PASS | PASS | Works 60 s before expiry; 15 s after: 403 `InvalidAccessKeyId`; fresh session (new fingerprint) works |

Layout note: Lakekeeper placed tables directly under the warehouse prefix
(`phase-d/<table-uuid>`), so the "prefix parent" key equals the warehouse root.

### Duration and cost (run 46323576530)

| | amd64 | arm64 |
| --- | --- | --- |
| Job | 21.4 min (23:29:25–23:50:48) | 20.6 min (23:29:27–23:50:02) |
| Build + provenance (Rauthy/authz cache hits; other images built) | 4.6 min | 3.8 min |
| D1 harness | 15.9 min, of which the expiry wait is 14.9 min | 15.9 min, expiry 14.9 min |

About 42 runner minutes per qualification run in total, in line with the plan's
D1 estimate plus one shared 900 s expiry wait. Required `Integration` is
unchanged; its PR runs stayed green (amd64 24.7 min, arm64 28.4 min on run
46321722742), within its documented baseline.

## Not covered by D1

D2 issuance policy and audit, refresh reauthorization, revocation timing, outage
behaviour, tampered tokens, TLS negatives on the STS hop and key rotation; D3
long-lived engine sessions, Trino bypass tests and Sail; the merged, re-qualified
STS revision on 4.55 (the pin above is an unmerged test pin).
No architecture diagram changes: this is a test profile, not an as-built change.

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

**STS cache.** Lakekeeper caches sessions by warehouse, table ID, location and
permission level and serves a cached session for **half its remaining lifetime**
([`credential_serve_window`](https://github.com/lakekeeper/lakekeeper/blob/a8e013b30e99e5a184486fe166c3ffb3781a7c36/crates/lakekeeper/src/service/storage/mod.rs#L158-L163)),
so a client can receive a session with 450–900 s left, and **different principals
with the same permission level share one session**. The cache key has no caller
identity. Runtime evidence records both (`stc_cache`, `lifetime`). This matters
for D2 audit, refresh and revocation accounting.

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
| — | `expiry` | botocore | The `lifetime` session works 60 s before expiry, is refused 15 s after with 403; a fresh session (new fingerprint) works as the valid control |

The job fails if any attempted case is not PASS; BLOCKED rows are reported and
never counted. All credential values are registered for redaction before use;
evidence carries only 16-hex SHA-256 fingerprints of access-key IDs.

## Results

Pending the first native run on both CPUs; results, run URLs, durations and
summed runner minutes are added here from the actual artifacts.

## Not covered by D1

D2 issuance policy and audit, refresh reauthorization, revocation timing, outage
behaviour, tampered tokens, TLS negatives on the STS hop and key rotation; D3
long-lived engine sessions, Trino bypass tests and Sail; the merged, re-qualified
STS revision on 4.55 (the pin above is an unmerged test pin).
No architecture diagram changes: this is a test profile, not an as-built change.

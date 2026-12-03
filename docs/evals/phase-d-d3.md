# Phase D3: engine qualification against the catalog gateway (branch-only)

**Trino, PyIceberg and two-team isolation passed on native amd64 and arm64.
Sail 0.7.3 is BLOCKED.** These results come from one qualifying run with per-issue STS
sessions (Lakekeeper credential cache off). Nothing changes on main: the
static-key path stays until D4. No gate was weakened and nothing was merged.

## Provenance

- [Qualifying run 46664910292](https://github.com/datopsis/lakehouse-integration/actions/runs/46664910292),
  integration `8cd152faffd1a612e35c00619d71a8fd6ca3f49b`, both native jobs green.
  The later merge of main changes documentation only; runtime code is identical.
- Branch-only pins in `phase-d3.pins.json`: SeaweedFS 4.55 STS
  `a4d465832872ef47e29e58d6bcda54ff751007c8`, authz
  `e36fc655c221045e1f4a5bda21f3dea7fb692953`, trino-ubi
  `dfd221990f0cb5b85a4e940c464cb0b8145d9e21` (unmerged #12, guarded client
  keystore; red only on the known Iceberg jar CVEs, as #10). Rauthy
  `b3351e41a1ff80e562676e4a67010095bf0306c9` is main's pin. Strict
  provenance passed for every image.
- Earlier runs on prior heads are history, not qualification:
  [46647901831](https://github.com/datopsis/lakehouse-integration/actions/runs/46647901831)
  (before the Trino pin; its Sail observation was invalid, see below) and
  [46654116789](https://github.com/datopsis/lakehouse-integration/actions/runs/46654116789)
  (first Trino protected run, same invalid Sail path).
- [Extracted sanitized evidence](phase-d-d3-native.json). Job time on the
  qualifying run: amd64 22.6 min, arm64 21.6 min (warm image caches).

## Profile

`phase-d3` reuses D2's gateway fixture with `LAKEKEEPER__CACHE__STC__ENABLED=false`.
Trino's protected path uses a **second gateway instance**. It has exactly one
`enforcing` binding (`trino-catalog`) and requires mTLS against a dedicated
connector CA. That CA is mounted only into this listener. The listener binds to
the catalog proxy's address on a private internal network (`d3-connector`). Only
the proxy namespace and Trino join that network. Trino gets a PKCS#12 client
keystore through trino-ubi's `client-keystore.properties`. Its catalog URI is
`https://connector-gateway:8445/catalog`. Engines hold no static S3 key.
A T13-shaped `d1.people` table carries T13's region row filter and email mask.

## Results (both CPUs identical)

| Case | amd64 | arm64 | What it proves |
| --- | --- | --- | --- |
| D3_per_issue_sessions | PASS | PASS | Cache off; 3 issuances = 3 distinct sessions = 3 STS calls = 3 ledger rows |
| D07_direct_clients_no_protected_credentials | PASS | PASS | PyIceberg, Sail-a and Sail-b identities get no credential for `people` on load or refresh, with all 4 delegation variants. Real PyIceberg read fails with `NoCredentialsError`, so there is no fallback. Ledger has zero direct protected issuances |
| D07_connector_certificate_isolation | PASS | PASS | See next table |
| D07_trino_unprotected_vending | PASS | PASS | Trino through the ordinary listener reads exact rows `[[1],[2]]` with a direct session. `people` fails (`GENERIC_INTERNAL_ERROR`) with 0 issuances: there is no exception on the ordinary listener |
| D07_trino_protected_credentials | PASS | PASS | Trino through the enforcing listener gets `enforcing`/`read` sessions for `people`. Container env has no `AWS_*`/`S3_*`. Sail-a/b network namespaces have no route to the listener |
| D07_trino_row_filters_and_masks | PASS | PASS | Exact T13 rows `[[1,"eu",null],[3,"eu",null]]`; filtered count 2; row 2 hidden; 0 unmasked emails |
| D07_trino_impersonation | PASS | PASS | User JWT with `X-Trino-User: oidc~trino-catalog` â†’ `PERMISSION_DENIED`, no rows. Connector's own token as Trino login â†’ 401. User token + connector cert at the enforcing listener â†’ 403 |
| D07_trino_arbitrary_path | PASS | PASS | `register_table`, `CREATE`/`CTAS` with another table's location, `remove_orphan_files` and `DROP` â†’ `PERMISSION_DENIED`. Another table's `$files`/rows â†’ `SCHEMA_NOT_FOUND`. Only catalog `iceberg` visible; no table created; ledger shows only `people` |
| D07_trino_credential_extraction | PASS | PASS | No credential field, JWT-shaped value, keystore password, connector client secret or fixture key appears in any query output, error message or Trino container log |
| D08_pyiceberg_expiry | PASS | PASS | Retained table/FileIO 15 s past expiry: metadata read and scan fail within 0.01 s with `PermissionError: Forbidden`. A fresh load gets a new session and exact rows |
| D08_two_teams_expiry | PASS | PASS | Team A (table e) and B (table f) are cross-denied at S3 (403 `AccessDenied`) and the catalog. This holds at issue, after refresh at expiryâˆ’300 s, and after first expiry. Expired first sessions â†’ 403 `InvalidAccessKeyId`; refreshed sessions keep working |
| D3_sail_0_7_3 | **BLOCKED** | **BLOCKED** | See Sail |

### Connector certificate authenticates nowhere else

The Trino connector certificate was presented to each service below. Statuses
were identical on both CPUs. Only the private enforcing listener accepts it, and
it still requires the connector's JWT.

| Target | Result |
| --- | --- |
| SeaweedFS S3, unsigned GET of a real object, with cert | 403 (same as without cert) |
| SeaweedFS S3, unsigned listing, with cert | 403, no bucket names |
| Rauthy token endpoint, `client_credentials` for `trino-catalog` without secret | 400, no token |
| Rauthy userinfo | 401 |
| authz serve `/opa/allow` (well-formed input, no service key), `/decide`, `/snapshot` | 401 each |
| Public catalog, no token | 401 |
| Public catalog (ordinary listener), connector token + cert, protected table | 200, **no credential** |
| Lakekeeper private listener, connector cert + token | TLS refused |
| Enforcing listener: no cert / wrong-CA cert | TLS refused |
| Enforcing listener: cert, no token / cert + reader token | 401 / 403 |
| Enforcing listener: cert + connector token | 200 (config), protected credential issued (`enforcing`) |

## Measurements (per-issue sessions)

Values are amd64 / arm64. Attempts are 8, 16 and 64 at concurrency 1, 8 and 32.
All attempts succeeded. Every load or query made exactly **1.0 STS call**. Every
PyIceberg load returned a distinct session.

| Engine | Conc. | Rate (/s) | p95 ms | max ms | STS calls/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| PyIceberg `load_table` | 1 | 12.2 / 8.9 | 129 / 128 | 129 / 128 | 12.2 / 8.9 |
| PyIceberg `load_table` | 8 | 20.5 / 16.4 | 517 / 579 | 517 / 579 | 20.5 / 16.4 |
| PyIceberg `load_table` | 32 | 21.0 / 17.6 | 1601 / 1859 | 1661 / 1980 | 21.0 / 17.6 |
| Trino `count(*)`, ordinary listener, table a | 1 | 3.0 / 2.4 | 521 / 515 | 521 / 515 | 3.0 / 2.4 |
| Trino `count(*)`, ordinary listener, table a | 8 | 6.1 / 4.8 | 1454 / 1795 | 1454 / 1795 | 6.1 / 4.8 |
| Trino `count(*)`, ordinary listener, table a | 32 | 7.1 / 6.2 | 5106 / 6302 | 5119 / 6332 | 7.1 / 6.2 |
| Trino `count(*)`, enforcing listener, `people` | 1 | 3.3 / 2.5 | 322 / 442 | 322 / 442 | 3.3 / 2.5 |
| Trino `count(*)`, enforcing listener, `people` | 8 | 5.1 / 4.3 | 1659 / 2091 | 1659 / 2091 | 5.1 / 4.3 |
| Trino `count(*)`, enforcing listener, `people` | 32 | 5.9 / 4.8 | 6414 / 7587 | 6456 / 7603 | 5.9 / 4.8 |

Trino latency is the whole query (table load, OPA, scan), not only issuance.
One CI run per CPU is not a capacity or stable-percentile claim.

## Sail 0.7.3: BLOCKED

Both teams ran with no `AWS_ACCESS_KEY_ID`/`SECRET`/`SESSION_TOKEN`. Only the
non-secret endpoint, region and TLS settings remained. Queries went through the
real per-team user gateway: alice â†’ team a, bob â†’ team b. The `SELECT 1`
transport control passed for both teams. Both
`SELECT â€¦ FROM bakeoff.d1.a` and `â€¦ d1.people` then failed in about 0.2 s with
`Failed to load table â€¦: unknown error: status code 403 Forbidden`. **Zero
credentials were issued** to either team identity. So Sail is refused at
**catalog table load**, before any storage access; it never reached the
point where vended-credential use could be observed. Sail was never given a key.

### Sail 403 diagnosis (owner check-in 2026-12-02)

One on-demand dispatch,
[run 47022279740](https://github.com/datopsis/lakehouse-integration/actions/runs/47022279740)
at `d93cd6f`, added read-only capture to the Sail case. Assertions and grants
were unchanged. Both CPUs gave identical results and all other cases passed again
([sanitized extract](phase-d-d3-sail-diagnosis.json)). Captured for each team
identity during its loads:

| Candidate origin | Evidence | Verdict |
| --- | --- | --- |
| Fixture grant gap | `oidc~d1-reader` and `oidc~d1-peer` both hold Cedar `select` on `d1.a` and `d1.people` | **Ruled out** |
| Lakekeeper / Cedar decision | 4 `authz_audit` rows per team, all `decision=true`, `cedar_permit`; no deny | **Ruled out** |
| Gateway issuance refusal | 0 ledger rows and 0 issuance-refusal audit rows for these identities, including for `people`, where a direct issuance attempt would log `protected_direct_table` | **Ruled out**: the table-load request never reached issuance |
| Gateway refusal after token verification | Would be audited as `catalog_request_refused` under the team principal; none | **Ruled out** |
| Gateway refusal **before** token verification | Audited under principal `unauthenticated` (authz `e36fc65` `catalog/mod.rs` ~L1049). The capture filtered by team principal and did **not** include these rows | **Open** |
| SeaweedFS 403 on an unsigned Sail object read | SeaweedFS request logging is off; S3 log has no request lines | **Open** (not observable) |

The catalog proxy and Lakekeeper logs had no matching 4xx/error lines; the
proxy's access logging is not enabled in this fixture. **Conclusion:** the 403
is not a grant gap and not a Cedar/Lakekeeper or issuance decision. It arises
after Lakekeeper permitted the preceding catalog calls and before any issuance.
Two origins remain:

1. a pre-verification gateway refusal of Sail's table-load request shape;
2. an unsigned storage read by Sail.

No fixture fix is proposed, because no grant is missing. Settling it needs one
more read-only dispatch (owner OK required): capture `authz_audit` rows for
principal `unauthenticated` in the Sail window, Sail debug logs
(`RUST_LOG=sail_catalog_iceberg=debug`) and SeaweedFS request-status logging.
Either way Sail stays BLOCKED: 0.7.3 does not use vended credentials
(docs/PHASE-D-PLAN.md section 3).

The earlier runs' Sail observations were invalid: the supervisor's unix-socket
path reset every stream, including catalog-only queries. They are not evidence.

## Not verified / limits

- Trino `SET SESSION AUTHORIZATION` was refused by the client protocol
  (`NOT_SUPPORTED`), not by a server decision. The server-side impersonation
  path is the `X-Trino-User` test. `SHOW CREATE`, `$properties`, `$files`,
  `system.metadata.catalogs` and `system.runtime.queries` were denied, so they had
  no output to inspect. `SHOW SESSION`, `EXPLAIN ANALYZE`, error text and logs were
  inspected.
- Trino refresh across a full 900 s session was not run for Trino (queries are
  short; every query made one fresh issuance). No Trino writes: authz OPA
  permits reads only (as D1).
- Network isolation is a single-host Docker topology. Host processes (the
  trusted supervisor, PyIceberg) can route to the private listener but are
  refused at TLS without the connector certificate.
- The trino-ubi JVM-wide keystore offers the certificate to any TLS server that
  requests one. Only the services listed above were probed.
- No token broker (D09), no D4 cutover, no HA. Owning-image security gates
  remain independent and are not waived by this green run.

## Diagrams

[`catalog-gateway-connector.svg`](../diagrams/catalog-gateway-connector.svg)
shows the D3 topology: direct clients on the ordinary listener, and Trino with
its dedicated-CA client certificate on the private `d3-connector` network. Only
Trino and the catalog proxy are on that network. The existing D2
`catalog-gateway.svg` now points to it.

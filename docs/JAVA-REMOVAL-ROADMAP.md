# Roadmap to remove Java completely

Status: evidence-based planning, 2026-12-14; target direction updated by the
2026-12-20/24 [owner decisions](DECISIONS.md). Owner direction is to remove Java
from the platform; this document approves **no new dependency, engine, image,
workflow change or feature loss**. Coordinator reviews; owner approves merge and
later migration choices. Keep existing security, functional and native amd64/arm64
gates throughout. [PQ migration](PQ-PLAN.md) proceeds before Java removal.

## 1. Recommendation and meaning of “complete”

Pursue Java removal, but do not promise a drop-in Trino replacement today.
The owner-selected end state is our own Rust service on Apache DataFusion with
authorization built in. Sail is an interim engine for already-qualified
unprotected Iceberg workloads. Remove Trino after qualified cutover. Keep
Trino for protected tables until an engine enforces Cedar decisions, row filters
and masks **inside execution**, with no bypass through direct storage credentials.
A SQL/JWT admission proxy cannot enforce arbitrary query semantics safely.

Complete removal means no JVM/JRE/JDK process, executable or Java archive in
supported runtime images; no Java-dependent build, test, provisioning, maintenance
or CI tool in the supported delivery path; and no Java fallback product or required
client driver. Historical documents and immutable evidence may still mention Java.
External users may choose Java clients, but Datopsis must provide and qualify a
non-Java path for every supported operation. Managed Java services do not count as
removal merely because their JVM runs somewhere else.

Treat lakehouse removal and organization-wide removal as separate milestones.
Neo4j is not in this lakehouse's compose topology, but retaining neo4j-ubi or the
Keycloak fallback as a supported platform option prevents an organization-wide
“Java-free” claim. No repository retirement is authorized by this planning PR.

## 2. Organization-wide inventory

Reviewed the GitHub organization repository listing, main trees and relevant
Containerfiles, artifact locks, scripts, dependency manifests and workflows,
read-only on 2026-12-14. Also inspected this integration's immutable pins and
authz PR #20 (`05a45e2c67de62605cf53aa6bf13625aa824c783`), because authz main is
only an initial one-file tree. This is a **source inventory**, not an unpacked
image/SBOM or running-process audit. “No direct Java found” is not proof about
unknown transitive binaries or runner-installed software.

| Repositories and inspected main revision | Java use / disposition |
|---|---|
| [**trino-ubi**](https://github.com/datopsis/trino-ubi/tree/26490e882b1af953d2324ac88a7a58a3bb7eab99) `26490e882b1a` | Direct runtime JVM. `Containerfile` copies JRE to `/opt/java`; `artifacts/trino.lock.json` pins Trino 484 and Temurin JRE 25.0.5+8 per CPU. Integration's required draft pin `b7e97fe97e67` adds Iceberg; D3 uses `dfd221990f0c`. OPA plugin and connector dependencies are Java archives too. Highest lakehouse removal priority. |
| [**neo4j-ubi**](https://github.com/datopsis/neo4j-ubi/tree/06b5b4ac9d052664fd374aa9db30dda3f6edf26b) `06b5b4ac9d05` | Direct runtime JVM. Community 2026.10.2 plus Temurin JRE 25.0.5+8, `/opt/java`, Neo4j JARs in `Containerfile` / `artifacts/neo4j.lock.json`. Separate graph workload, not a lakehouse dependency. Inventory actual users before replacement or retirement. |
| [**lakehouse-integration**](https://github.com/datopsis/lakehouse-integration/tree/92a4edfb33805a57e32cae230c72367c30bef816) `92a4edfb3380` | Invokes Trino's Java `keytool` in `integration/tls_setup.py`, `auth_trino.py` and evaluation helpers. `evaluation/idp/providers.py` pins Keycloak 26.8.2 as an evaluated fallback; IDP bakeoff/scanning runs Java when selected. Main Python/PyIceberg and Spark Connect client path is not a JVM server. |
| [**sail-ubi**](https://github.com/datopsis/sail-ubi/tree/e96e068f926b8fecb3939e953389685ee4780032) `e96e068f926b` | Rust Sail 0.7.3 runtime; Python `pyspark-client==4.2.0` is the remote Spark Connect client, not local Spark. No JVM in the declared image. Keep client-only mode; replacing it with full PySpark/local Spark or `spark-submit` would reintroduce Java. |
| [**datopsis-authz**](https://github.com/datopsis/datopsis-authz/tree/d08a3b6405afc4a076a063c42b56ba2e5c41643b) `d08a3b6405af` main; implementation PR #20 above | Rust workspace/adapter. No own JVM runtime found. Engine fixtures invoke Trino/keytool and therefore have transitive Java test dependencies. Remove or migrate supported fixtures at final cutover, retaining historical evidence. |
| [**lakekeeper-ubi**](https://github.com/datopsis/lakekeeper-ubi/tree/fe19d7f9a5e603c7f7457f4a3a56e1af8cd8d2e7) `fe19d7f9a5e6` | Rust upstream binary, no Java required by declared runtime. Iceberg REST is a protocol, not a requirement to ship Iceberg Java JARs in the catalog. Preserve non-Java catalog and clients. |
| [**rauthy-ubi**](https://github.com/datopsis/rauthy-ubi/tree/4d196b87639e410a01ca5dab353826ae13ee445c) `4d196b87639e` | Rust identity server with web UI tooling, no direct Java requirement found. Chosen identity provider. Keycloak fallback lives in integration evaluation, not a separate datopsis Keycloak repository in the listing. |
| [**seaweedfs-ubi**](https://github.com/datopsis/seaweedfs-ubi/tree/fd9b0001ee86a432faf773d40ab6f528dbfdad67) `fd9b0001ee86` | Go runtime; no direct Java requirement found. Required lock remains 4.53; Phase D override is 4.55. Neither source-language label proves TLS/provider or archive contents. |
| [**postgresql-ubi**](https://github.com/datopsis/postgresql-ubi/tree/c31b5b8f53873c0e733d5271df45fba4643a4334) `c31b5b8f5387`; [**postgresql-lakekeeper-ubi**](https://github.com/datopsis/postgresql-lakekeeper-ubi/tree/1054729c5fa934e2a801a36d81a8b2b264aa8829) `1054729c5fa9` | Native PostgreSQL and declared extension set; no PL/Java dependency found in reviewed packaging. Do not introduce Java extensions during migration. |
| [**nginx-ubi**](https://github.com/datopsis/nginx-ubi/tree/daa579b519174c033dd40cf0ad65dcc4bfbd54e1) `daa579b51917`; [**openresty-ubi**](https://github.com/datopsis/openresty-ubi/tree/091bdd71ab3ba1ab4fe97306e96a4011b0dbe991) `091bdd71ab3b` | Native nginx/OpenSSL and OpenResty/Lua packaging; no direct Java runtime/tool requirement found. nginx docs discuss Java/PlantUML as an alternative, not an installed dependency. |
| [**clickhouse-ubi**](https://github.com/datopsis/clickhouse-ubi/tree/24e174558d316072e238d31cb17920ffa9398ffa) `24e174558d31`; [**clickhouse-production-stack**](https://github.com/datopsis/clickhouse-production-stack/tree/ccf0b0808dec5e40d4dc19f8b2911a4a49f8f577) `ccf0b0808dec` | Native ClickHouse and Ansible/Compose tooling; no direct Java requirement found in reviewed deployment/build paths. This is not approval to substitute ClickHouse for all Trino functions. |
| [**container-hardening**](https://github.com/datopsis/container-hardening/tree/d4f84d9fefda90ac254910c21cf421db8692061a) `d4f84d9fefda` | Reference/security tooling and workflows reviewed; no direct JVM invocation found. Scanner fixtures mentioning `java-archive` are ecosystem test data, not Java execution. Full third-party tool closures unverified. |
| [**aws-infrastructure**](https://github.com/datopsis/aws-infrastructure/tree/ac874aa947641f2774f9b6b369c990ba27cdee0a) `ac874aa94764`; [**davit**](https://github.com/datopsis/davit/tree/d8dba807ef13d539421dd2dbb6c81ed657a68e92) `d8dba807ef13`; [**.github**](https://github.com/datopsis/.github/tree/171fe85d35cb7aa1a54748c88a33f01e1b778e08) `171fe85d35cb` | Infrastructure/docs or initial repository trees; no direct Java execution found in reviewed files. Empty/initial product trees are not qualification of future implementations. |

These are all **18 repositories returned by the organization API** for this
review's credentials. Private/inaccessible repositories, uncommitted local work,
other branches not named here, submodules/vendor closures and external deployment
systems are not exhaustively covered. Re-enumerate at each exit milestone.

Evidence anchors:
[Trino runtime](https://github.com/datopsis/trino-ubi/blob/26490e882b1a/Containerfile),
[Neo4j runtime](https://github.com/datopsis/neo4j-ubi/blob/06b5b4ac9d05/Containerfile),
[Neo4j scope/removed Parquet import](https://github.com/datopsis/neo4j-ubi/blob/06b5b4ac9d05/README.md),
[Sail runtime/client scope](https://github.com/datopsis/sail-ubi/blob/e96e068f926b/README.md),
[authz test workspace](https://github.com/datopsis/datopsis-authz/tree/05a45e2c67de62605cf53aa6bf13625aa824c783),
[current keytool generation](../integration/tls_setup.py),
[IDP fallback pin](../evaluation/idp/providers.py),
[IDP decision/evidence](IDP-BAKEOFF.md).

### Build, test and tooling closure

The inspected organization workflows show no standalone Maven/Gradle/setup-java
build pipeline. Trino and Neo4j workflow lock refreshes explicitly select JRE 25;
image/runtime tests run those products, and integration/evaluation tests run
keytool inside Trino's pinned image. Removing an Actions `setup-java` step would
therefore miss the real Java dependency. GitHub-hosted runner preinstalls are not
our delivered runtime but must not be required by our workflows after cutover.

The Iceberg draft PR packages the official upstream connector archives, not an
own Maven build. Its description records **317 JARs / 253.70 MiB** in the Iceberg
plugin payload alone, in addition to the server/JRE. This is PR evidence, not a
new measurement of the currently pinned image or its compressed size. An
Iceberg-compatible Rust/Python stack does not need those JARs; preserving the REST
catalog, Iceberg data/metadata and interoperability is the goal. Inventory optional
JDBC/BI tooling separately: a Java JDBC driver is an external client dependency,
and replacing Trino's protocol can break that path even without a server JVM.

## 3. Why remove Java — and what this does not prove

Removing JVMs and unused connector ecosystems can reduce runtime components,
attack surface, dependency review/CVE workload, memory and image transfer size.
Those gains must be measured; Rust or C++ does not make a replacement vulnerability
free. Native providers such as aws-lc add C code and their own security burden.

There is concrete current dependency pressure. [trino-ubi draft PR #2](https://github.com/datopsis/trino-ubi/pull/2)
remains open and blocked: its recorded native amd64/arm64 gate evidence reports
Guava 33.7.1-jre embedded in Iceberg (fixed 33.7.2) and Jackson 2.22.2 embedded in
Parquet (fixed 2.22.3). The shaded Guava namespace is required by the REST catalog
path; deleting or swapping that JAR breaks linkage and is not an approved fix.
The PR's [recorded run](https://github.com/datopsis/trino-ubi/actions/runs/42823620083)
is historical, not a fresh scan of today's pins. The policy remains: wait for
fixed upstream artifacts; no patched JARs, exemptions or gate weakening. Neo4j's
own documented Parquet-Jackson exclusion disables Parquet import; it is a separate
existing scope choice and does not authorize the same surgery in Trino.

PQ lag is a dependency-management concern, not proof that Java can never do PQ.
Java 27 added JEP 527; the [Java team release report, 2026-09-16](https://inside.java/2026/09/16/jdk27-security-enhancements/)
says it already shipped. Qualify it for Trino now while the nginx proxy supplies
immediate configurable ingress protection. Pinned Temurin 25 backport coverage
is unverified, as explained in [PQ-PLAN.md §5](PQ-PLAN.md#5-why-nginx-goes-in-front-of-trino-now).
Removing Java must not delay the hybrid/TLS 1.3 work or be sold as its prerequisite.

## 4. Candidates and the gaps that decide feasibility

Latest upstream documentation was checked on 2026-12-14. It can describe newer
versions than our Sail **0.7.3** pin; it is not evidence that a pinned engine has
a feature. No candidate installation, benchmark or dependency change is approved.

| Candidate | Fit | Gaps and decision |
|---|---|---|
| **Sail (interim engine)** | Existing Rust Spark Connect engine, Arrow/Parquet and Iceberg interoperability already exercised here. Lowest incremental platform change for supported team workloads. | Pinned 0.7.3 lacks qualified vended credentials; gateway refuses protected-table access. No qualified Trino-compatible SQL endpoint, per-user OPA row/mask integration or federation replacement. Interim unprotected-table workloads only; not the end-state engine. |
| **Own Rust service on Apache DataFusion (owner-selected end state)** | Rust embeddable query engine with extension points for plans, sources and policy enforcement. Can reuse Cedar/REST contracts. | DataFusion is a library, not an operated Trino-equivalent server. Need protocol/auth, cancellation, scheduling, tenancy/resource isolation, distributed execution choices, catalog/write/maintenance implementation, audit and enforceable plans. Authorization is built in; engine repo/name comes later. Implementation and cutover qualification remain required. |
| **ClickHouse** | Existing native analytical platform may serve materialized/derived analytical workloads. | Different execution/storage semantics. Current repositories do not qualify Trino's Iceberg mutation/maintenance, federation, JWT or policy behavior in ClickHouse. Candidate only for selected workload migration; independent detailed evaluation required. |
| **DuckDB or another native embedded engine** | Possible local/embedded analytics without a JVM. | Not Rust, not a multi-tenant distributed SQL/authorization service. Extension, Iceberg writes, service protocol and operational parity unverified. Do not choose it just to delete Java quickly. |
| **Neo4j replacement: native graph or remodelled PostgreSQL** | Separate graph stream; bounded relationship workloads may fit PostgreSQL, already in platform. Memgraph advertises Bolt/Cypher migration paths. | No verified deployed graph workload inventory. Need Cypher/Bolt semantics, indexes, transactions, procedures, backup/restore and licence/operations review. Memgraph is a candidate, not an approved dependency or necessarily Rust. Remove unused graph capability if owner confirms no requirement; otherwise evaluate separately. |

Primary references:
[DataFusion introduction and embedding model](https://datafusion.apache.org/user-guide/introduction.html),
[DataFusion extension ecosystem](https://datafusion.apache.org/versions/56.0.0/library-user-guide/extensions.html),
[Sail latest Iceberg feature checklist](https://docs.lakesail.com/sail/latest/guide/sources/iceberg/features.html),
[Sail latest SQL support](https://docs.lakesail.com/sail/latest/guide/sql/features.html),
[Memgraph documentation](https://memgraph.com/docs).
The Sail “latest” page currently labels itself 0.8.0. Its claims must be retested
at a reviewed release pin; no automatic 0.7.3 → 0.8.0 upgrade is implied.

### Trino capability gap and required evidence

| Capability retained today | Replacement gap | Exit test / owner |
|---|---|---|
| SQL and client protocol | Spark SQL syntax and Spark Connect are different from Trino SQL/HTTP/JDBC; DataFusion alone supplies neither Trino's protocol nor distributed service. | Integration/consumer owners inventory real queries, types, errors, pagination, cancellation and BI connections; exact results and an approved migration for every required client. |
| OPA/Cedar row filters and column masks | Team-level admission does not enforce per-row policy; there is no **qualified Rust replacement in this platform** for Trino's current integration. This is not a universal claim that Rust cannot implement it. | Authz/engine owners enforce at logical/physical plan and all reads/writes; aliases, joins, views, subqueries, metadata, pushdown, alternate APIs and direct S3 paths cannot bypass. Preserve T13 row/NULL-mask assertions and C1–C8. |
| JWT auth and live revocation | Trino validates users and calls OPA; Sail runs one identity per team behind a JWT gateway. These are different trust models. | Authz/identity owners prove issuer/audience/algorithm validation, group/grant removal within existing bounds, outage fail-closed/recovery, durable attributable audit; reject token forwarding as proof of per-user execution identity. |
| Iceberg writes and credential vending | Existing pinned Sail has no qualified vended-credential path; no promise of complete MERGE, merge-on-read or transactional parity. | Engine/catalog owners qualify per-user/table STS issuance, refresh, expiry and denied paths; no shared broad key for protected tables. Keep D1–D4 credential/activation guarantees. |
| CREATE/INSERT/UPDATE/DELETE and cross-engine correctness | T1–T12 qualify specific Iceberg v2/Parquet behavior, not an abstract feature label. | Integration owner reuses exact rows, affected counts, snapshot lineage, schema evolution/time travel, positional delete behavior and PyIceberg/other-engine readback. MERGE needs its own contract if required. |
| Maintenance and durability | Trino supplies optimize, snapshot expiry and orphan removal; operational failure handling is product behavior, not just a parser feature. | Preserve retention refusals, no live destructive tests, complete object-reference checks, T5 recreation, T8 acknowledged-write/crash guarantees and the exact default-encoding canary until legitimately superseded. |
| Federation/connectors | Trino ecosystem breadth has no proven equivalent here. Not every packaged connector is a supported or used feature. | Consumer owners enumerate actually used catalogs, cross-source joins, data types, consistency, pushdown and credential isolation. Qualify each or obtain an explicit feature-retirement decision before removing it. |
| Operations/security | A custom service inherits query limits, noisy-neighbor control, TLS/agility, telemetry, readiness, upgrades and patching. | Native amd64/arm64 provenance, vulnerability/RustSec gates, TLS rejection tests, profile/CBOM negotiation tests and measured recovery/resource limits pass unchanged or are replaced by stronger reviewed equivalents. |

## 5. Target architecture and migration phases

![Java-free target with enforced query plans and separate graph retirement gate](diagrams/java-removal.svg)

[Editable source](diagrams/java-removal.md). Dashed/conditional items are unresolved
engineering, not an assertion that the feature already exists. The owner chose
self-hosted first with a later managed-service path, davit as the authz name, and
a later own Iceberg REST catalog including OpenLineage features. Keep Lakekeeper and
the gateway until that replacement; keep SeaweedFS. See
[Target architecture](ROADMAP.md#target-architecture-owner-decisions).

### J0 — pin the inventory and required behavior

Owners: integration and each repository maintainer. Capture source/runtime/tool
inventories and consumer workload requirements; distinguish runtime, build,
provisioning, fallback and external-client Java. Reuse existing CI SBOM and scan
artifacts; do not unpack images or run scanners in a Cloudroom sandbox. Add a
before/after record of JAR count/bytes, runtime image size, memory, CVE gates and
all supported operations. Retain provenance and both architecture identities.

Exit: every Java occurrence has an accountable repo and migration/retirement
path, and every Trino/Neo4j/Keycloak consumer has a recorded requirement. Unknown
consumers or expired CI artifacts mean incomplete evidence, not permission to cut.

### J1 — remove optional Java dependencies and evaluate bounded workloads

Keep Rauthy as the supported identity provider; retire Keycloak fallback only
with a new owner decision superseding 2026-11-13 and after Rauthy recovery/HA
criteria are demonstrated. Freeze new Java dependencies by review policy, without
changing workflows in this PR. Identify unused Neo4j deployments separately.
Keep Python Spark Connect client-only mode and plan PEM-native PKI tooling to
replace keytool when Java consumers disappear.

Evaluate released Sail against a **read-only or isolated disposable** copy of
approved unprotected workloads. Compare exact outputs and operational limits;
never duplicate mutating production queries into two engines. No new dependency
or production database change occurs without separate approval.

Exit: approved workload subset has exact semantic/client compatibility, expected
resource costs, security boundaries and rollback path on both CPUs. If Trino is
still the rollback service, this is a migration milestone, not Java-free status.

### J2 — close the security, write and federation gaps

Build toward the owner-selected Rust service on Apache DataFusion with
authorization built in. Keep Sail as an interim engine for unprotected tables.
Reuse Cedar and the catalog gateway; implement policy inside the
engine and keep direct credential paths constrained. Prove JWT and revocation,
row/mask behavior, vended credentials and restrict-first activation, writes,
maintenance, streaming/cancellation and required federation. Preserve all existing
regression, disclosure and vulnerability gates; no jar patches while waiting.

Replacement-engine requirement: automatically recover after an identity-provider
outage with no process restart. Prove this with a native amd64/arm64
outage-and-recovery test: exact rows after Rauthy returns and continued denial
for revoked users. See the [deferred Trino limitation](known-issues/trino-idp-outage-recovery.md)
and owner decision of 2026-12-20.

Exit: all required gaps above have native amd64/arm64 evidence and coordinator
review, not just issue links or successful startup. Protected-table cutover is
blocked until all enforcement and bypass tests pass. Upstream release or licence
blockers can delay removal; they do not justify admitting unprotected access.

### J3 — cut over workload by workload, then remove Trino

In reviewed deployment PRs, use a single writer per migrated workload; drain
sessions, validate final snapshots/rows and catalog/storage permissions, switch
clients, and observe the qualified revocation/recovery/resource contract. Specify
rollback to the last qualified engine and compatible table state. Replayed writes
must not duplicate data. Retain old evidence and stop the old service only after
owner-approved observation/rollback criteria have been met.

Exit: no supported workload, maintenance command or required client depends on
Trino; exact functional/security/native CI contract passes with replacement;
remove Trino image/pin, JVM flags, OPA Java plugin packaging and keytool/test truststores
in reviewed code/config PRs. The existing gate may still carry historical Trino
tests during transition; remove its delivery dependency only after replacement
coverage is established. Do not silently delete assertions to get Java-free CI.

### J4 — close the organization-wide Java boundary

Resolve Neo4j independently: owner-approved retirement if unused, or qualified
native graph/data-model migration with verified export/import, exact graph/query
results, indexes/constraints, auth, restore and rollback. Do not substitute another
Java graph server. Retire Keycloak as a supported fallback and migrate active
realms/clients if any; removing an evaluation fixture alone is not migration.
Replace Java tooling and required JDBC clients with qualified non-Java paths.

Exit: organization listing rechecked; existing per-image CI SBOM/scan artifacts
show no shipped JVM/JAR closure on either native CPU; workflow/tool audit and
process evidence show no Java invocation in supported paths. Fail an admission
check on a reintroduced JVM/archive/tool requirement once a future implementation
PR adds that policy. Source mentions in retained docs are not prohibited. Sign-off
is owner merge approval, not a `reviewed_by`/`reviewed_on` field added by an agent.

## 6. What we may lose, and the honest stopping rule

Without further engineering we lose Trino's SQL/HTTP/JDBC compatibility, connector
breadth, qualified OPA row/mask enforcement and portions of its Iceberg write,
maintenance and distributed operations. We may also lose Neo4j-specific Cypher,
Bolt tooling or procedures, and an independently tested identity fallback if
Keycloak is retired. These are choices for the owner, not acceptable incidental
regressions hidden under a language migration.

Do not assign a fixed completion date until J0/J2 establish the upstream and
consumer gaps. Prefer a smaller supported surface with explicit owner-approved
retirements over a large bespoke compatibility server. Keep Java temporarily if
removing it would weaken authorization or data correctness. That is an honest
intermediate state; the final goal remains complete removal, not a permanent
unreported JVM sidecar.

Not verified: live Java deployment counts; current compressed image size or CVE
counts; complete transitive build/tool closures; workload demand outside the
reviewed repositories; a replacement's performance, write/federation or security
parity; graph migration feasibility; current Trino-on-Java-27 behavior. All require
future approved work and CI evidence. No replacement dependency is approved here.

Related: [PQ plan](PQ-PLAN.md), [Phase D plan](PHASE-D-PLAN.md),
[authorization plan](AUTHZ-PLATFORM-PLAN.md), [documentation index](README.md).

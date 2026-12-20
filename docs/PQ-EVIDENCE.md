# Negotiated TLS evidence (Step 1 implementation)

Owner decision, 2026-12-20: Java 25 remains Trino's default. There are no nightly
Java 27 runs or planned default promotion; the opt-in Java 27 variant remains
available for manual profiles only as the platform moves away from Java query
engines. Trino outbound catalog, S3 and Rauthy hops remain classical residuals
in the default profile. Historical Java 27 qualification evidence below does
not change this policy; it supersedes earlier rollout instructions in this plan.

Status: real-operation runtime gates passed on native amd64 and arm64 at
`b7dbadc`. Reporting corrections and diagrams are finalized in this follow-up;
required Integration on the follow-up head remains to be checked. Coverage is
partial. **Hybrid everywhere is not established.**

Reviewed native runs (amd64 / arm64 job durations):

- [Required Integration 49562990985](https://github.com/datopsis/lakehouse-integration/actions/runs/49562990985):
  29m34s / 28m13s; all 24 baseline assertions, 21 C1–C8 results and strict image
  provenance passed. Rauthy/authz image caches hit on both CPUs.
- [T13 49569584848](https://github.com/datopsis/lakehouse-integration/actions/runs/49569584848):
  57m26s / 59m00s; all 15 cases passed. Cache misses drove builds of
  55m03s / 56m26s; authenticated runtime was 1m28s / 1m35s.
- [Java 27 49583375891](https://github.com/datopsis/lakehouse-integration/actions/runs/49583375891):
  4m59s / 5m52s; all 15 cases passed. Owner canonical selected-lock SHA-256
  `205516abd6d37af77b4eb2bfc787f04b2fc455c1709a86ac9065428fb36114b4`
  matches the image label on both CPUs; Java 25 remains required/default.
- [D2 49584940001](https://github.com/datopsis/lakehouse-integration/actions/runs/49584940001):
  43m46s / 48m24s; all 15 cases passed with no blocked cases.

All sanitized artifacts and image provenance were inspected on both CPUs. T13,
Java 27 and D2 ran once each, sequentially. Their operations are unchanged by this
report-only follow-up; they are not rerun to relabel an already captured group.

Required duration is **above the accepted ~26–27min**. Compared with PR A's warm
26m16s / 26m59s, the certificate-negative suite grew from 13m46s / 13m51s to
14m44s / 14m46s, while build time also increased. The precise cause is not isolated;
all cases remain mandatory. No unchanged expensive rerun is used to seek a faster
number. Final-head timing and coordinator acceptance remain open.

No FIDO429, 1m body rejection or nginx 30s upstream read-timeout failure appeared
in these passing runs. Limits remain unchanged. The earlier failed evidence-only
amd64 run 49532437516 exhausted exactly three FIDO HTTP429 attempts; no additional
attempts or mirror were added. There is no production, multi-node, signature-PQ
or Trino security-release qualification (known Iceberg jar HIGHs remain).

The existing native Integration and authenticated profiles collect public
ServerHello metadata while performing their normal operations. This is not a
second runtime test suite. Required Integration and scheduled T13 retain Java 25.
The manual `t13.yml` profile `pq-java27` selects the owning Trino repository's
locked `java27-qualification` variant, verifies its canonical selected-lock
provenance digest and runs the existing authenticated whole-stack operations.
No jar/security gate is bypassed or security qualification claimed.

## Reports and attribution

Baseline evidence is `reports/sanitized/tls-negotiation.json` after normal cleanup.
Authenticated/D1–D3 evidence is included in each suite's existing sanitized artifact
at `t13/<suite>/tls-negotiation.json`. The Java 27 report lives under
`t13/whole-stack/`, with `java_variant` identifying
the actual build. Source pins and native architecture are recorded in each file.

Each `rows` entry records hop, client/container and image, server/container and
image, protocol, selected group, cipher, profile, classification, reason and owner.
Connection endpoints, TCP ports, capture timestamp and the successful operation
window provide attribution. The narrowest matching callback identifies nested
operations. PyIceberg/Arrow reads use their dedicated existing T2 windows; mixed
runner libraries remain unattributed, rather than borrowing a separate probe's
negotiation. Negative/probe/outage windows cannot qualify positive operations.
Container names/images identify service processes, not the exact internal SDK;
independently identifying that SDK still requires client instrumentation.

Classifications are:

- `hybrid`: attributable positive-operation connection selected the recognized
  X25519MLKEM768 group under TLS 1.3. No signature or whole-stack PQ claim.
- `classical-residual`: measured classical TLS 1.3 selection, with a reason and
  owning client repository. A capture does not establish a provider-level blocker;
  the report says so rather than inventing one.
- `unknown`: missing/unknown group, incomplete identity/library attribution,
  unexercised hop or an observation outside TLS 1.3. No hybrid pass is implied.

H01–H16 always appear: unobserved IDs get explicit unknown records. One observation
does not qualify every direction or library represented by that hop ID. Missing
profile digests and certificate-signature evidence also remain explicit unknowns.
A report with unknown rows is marked partial; never claim **hybrid everywhere**.

## Observed selections and remaining scope

These are per-connection observations on **both** native architectures, not a
claim that every connection within an H-ID has the same selection. Reports retain
protocol, cipher, profile, endpoint tuple, operation, reason and owner per row.

| Hops | Real-operation selection | Classification / owner and remaining scope |
|---|---|---|
| H01 Trino ingress | Capable SQL client: X25519MLKEM768; ordinary Python: X25519 | Hybrid control / classical-residual; nginx-ubi and lakehouse-integration own respective clients |
| H02, H03 Trino catalog/S3 | Java 25: X25519; manual Java 27: X25519MLKEM768 | Classical-residual by default / hybrid qualification; trino-ubi |
| H04 Trino OIDC/OPA | Java 27→Rauthy: hybrid; OPA: X25519 even with Java 27 | Hybrid / classical-residual; trino-ubi and datopsis-authz; measured provider blocker not established |
| H05 Rauthy clients | X25519 on ordinary Python/service clients | Classical-residual; each client owner, not a blanket Rauthy-server limitation |
| H06, H09 authz decisions | X25519 to authz HTTPS | Classical-residual where client attributable; shared-process origins remain unknown; datopsis-authz / lakekeeper-ubi |
| H07 catalog gateway | Trino→gateway X25519 | Classical-residual; trino-ubi / datopsis-authz; mixed runner libraries unknown |
| H08 gateway→nginx | Not uniquely observed on shared-namespace loopback | Unknown; datopsis-authz; needs namespace-local capture or client logs |
| H10 PostgreSQL | Lakekeeper: X25519; Rauthy: X25519MLKEM768 | Classical-residual / hybrid; lakekeeper-ubi / rauthy-ubi; pg_stat_ssl alone is not group proof |
| H11 Lakekeeper→S3 | X25519MLKEM768 | Hybrid observed; lakekeeper-ubi; not a claim about every STS operation |
| H12 Spark/gateway | Selected nginx values corroborate TLS; runner SDK attribution incomplete | Unknown for complete hop; datopsis-authz / lakehouse-integration |
| H13 Sail catalog/S3 | X25519MLKEM768 on attributable Sail connections | Hybrid observed; sail-ubi; secondary broker/group paths remain partial |
| H14 SeaweedFS roles | X25519MLKEM768 on identifiable role directions | Hybrid observed; seaweedfs-ubi; unobserved directions remain unknown |
| H15 PyIceberg/runner | REST X25519; dedicated T2 S3 reads include X25519MLKEM768 | Classical-residual / hybrid where attributed; lakehouse-integration; mixed libraries remain unknown |
| H16 Rauthy cache | No multi-node cache operation | Unknown; rauthy-ubi; single-node fixture |

The Java 27 and D2 artifacts predate a reporting-only server attribution fix:
`cedar` shares PostgreSQL's namespace; server port 8443 is authz, 5432 is SQL.
Original rows retain the exact endpoint tuple under `connection`, TLS1.3 and
X25519 even when the old hop was `unmapped`. The correction uses that listener
port; it does not invent or alter the selected group. Likewise catalog gateway
8445 and nginx 8181 share an IP. Outbound connections from a namespace containing
both gateway and Lakekeeper remain unknown unless the originating process is
resolved. Neither service borrows the other's hybrid observation. Original CI
artifacts are retained unchanged; future reports apply the corrected attribution.

## Measurement and data boundary

`tls_wire.py` admits only IPv4 TCP packets whose payload begins with a TLS
ServerHello. tcpdump streams bounded 2048-byte snapshots directly into a parser;
**packet data is never written to a file**. Only selected public protocol/group/
cipher and endpoint metadata survives parsing. HelloRetryRequest and ClientHello
offers are excluded. Retransmitted/duplicate interface observations are deduplicated.
Full TLS 1.3 ServerHellos distinguish PSK/resumed from non-PSK handshake mode;
truncated hellos and TLS 1.2 resumption remain unknown. ServerHello selection alone
does not prove that certificate authentication or the application operation passed.
Only successful existing operation windows qualify observations in the table.

The pinned nginx profiles already log `$ssl_curve` (selected), `$ssl_protocol`
and `$ssl_cipher`. The report retains these values only for successful catalog,
SQL and Spark operations, without request paths, tokens or headers. These
second-resolution log windows corroborate selection; they do not uniquely
identify a client library. `pg_stat_ssl` separately records live real sessions'
protocol/cipher and connection addresses/ports. **It does not prove a KEX group**;
that evidence must come from the ServerHello on the corresponding real path.

The worker stops by its exact recorded PID after verifying its command belongs to
this capture. Normal and interrupted cleanup stop owned workers. Collectors do
not create new connections to qualify a group, disable verification, export TLS
keys or add a runtime dependency. tcpdump already belongs to native CI prerequisites.
Public metadata receives the repository's existing fail-closed redaction.

## Limits and acceptance

IPv6, split TCP/TLS headers, extensions beyond the bounded snapshot, pre-existing
connections and removed ephemeral containers can be unobserved. These remain
unknown. TLS 1.3 certificate signatures are encrypted and cannot be inferred from
this capture. A process behind a shared namespace needs endpoint/port attribution;
this report does not imply per-library instrumentation of every SDK in that process.
The [IANA TLS Supported Groups registry](https://www.iana.org/assignments/tls-parameters)
identifies X25519MLKEM768 as 4588 (`0x11ec`); unknown numeric IDs remain unknown.

Both native architectures must produce reviewed operation evidence before any
qualification statement. CI will establish coverage and runtime cost. The accepted
required Integration duration remains approximately 26–27 minutes; any increase
must be reported. No container/build/scanner validation runs locally. Failed cold
runs are diagnostic evidence, not the required warm duration metric.

The Trino ingress control uses the already built nginx image’s OpenSSL tool as a
real authenticated SQL client. It derives the preferred group from the named profile, obtains exact
SELECT42 rows, validates HTTPS
next-page URLs and correlates a request ID with server `$ssl_curve`. Its hybrid
selection is added to H01 with a runtime-checked profile digest. This proves one
capable ingress pair; it does not relabel ordinary Python clients as hybrid.

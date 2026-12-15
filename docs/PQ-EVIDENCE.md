# Negotiated TLS evidence (Step 1 implementation)

Status: native collection has produced public selected-group observations on both
architectures, but ingress qualification remains pending. Failed Integration
49542726474 exposed frontend startup, JWT key-mode and namespace-stat permission
errors; its partial observations do not qualify the gates. The attribution fix
uses image identities and shared-namespace aliases instead of misleading IdP
deployment names. The coordinator-approved `c6911ea` image revision supports the
guarded loopback proxy mode used by this implementation.

[Integration 49560172737](https://github.com/datopsis/lakehouse-integration/actions/runs/49560172737)
passed all 21 C1–C8 results on both native architectures, including authenticated
Trino ingress and no-bypass attempts from 13 peer containers. Its reports include
hybrid Rauthy→PG and classical selections on other paths, with unresolved paths
explicitly unknown. Required Integration still failed: baseline dispatch stopped
on a malformed `probe()` call before SQL/JWT assertions. That call is corrected
and the hybrid SQL control is explicitly required in the result inventory; native
baseline and warm duration evidence remain pending.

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

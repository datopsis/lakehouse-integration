# D09 token broker integration (on demand)

Qualification pending. Runtime results are not inferred from unit tests or from
[authz PR #17](https://github.com/datopsis/datopsis-authz/pull/17).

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

Every case starts NOT RUN for both CPUs. A result becomes PASS only after its
native artifact is inspected. Sail consumption remains BLOCKED until measured.

| Case | amd64 | arm64 |
| --- | --- | --- |
| Provisioning and genuine Rauthy claims / verified catalog control | NOT RUN | NOT RUN |
| Replacement before original expiry / modes and UID | NOT RUN | NOT RUN |
| Real Rauthy outage, receiver expiry, cleanup and recovery | NOT RUN | NOT RUN |
| Renewal principal group removal | NOT RUN | NOT RUN |
| Human removal, another team member and broker continue | NOT RUN | NOT RUN |
| Wrong-team catalog use and mount isolation | NOT RUN | NOT RUN |
| Actual argv/environment, broker logs and audit secret inspection | NOT RUN | NOT RUN |
| Sail reopens replaced pathname in retained engine | BLOCKED | BLOCKED |
| D3 Sail 403 origin (fresh, unexpired broker token) | NOT RUN | NOT RUN |

The retained Sail processes start before replacement. Initial table-load
observations precede lifecycle injections and use fresh, unexpired tokens.
`d09_sail_initial` records unauthenticated and team authz audit rows, Sail debug
logs with `RUST_LOG=sail_catalog_iceberg=debug`, and SeaweedFS request statuses.
A passive Fluent JSON collector uses a local Unix socket and retains only
status, operation, object path, error code and source address; no HTTP headers,
query strings, credential IDs or bodies. Later D3 observations are distinguished
from the initial failure: the old broker token may already be expired then.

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
- Atomic concurrent readers, malformed/TLS/JWKS/429/5xx, unsafe paths, wrong
  issuer/client/secret, elevated audit login, audit/clock outages and in-flight
  renewal revocation were qualified in upstream native mocks. Those results
  do not become real-stack PASS claims here.
- No production deployment, HA, stolen-token immediate invalidation, cancellation
  of admitted work, or erasure of copied data. Existing security gates remain
  independent; no exemption is implied by runtime success.

[Broker topology](../diagrams/token-broker-integration.svg).

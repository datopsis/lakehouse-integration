# Trino recovery after an identity-provider outage

Status: **deferred per owner, 2026-12-20**. Documentation only; no automatic
restart or upstream report is planned.

After a Rauthy outage, Trino's Iceberg REST catalog OAuth2 session refresh keeps
failing after Rauthy returns. In the measured native amd64 and arm64 runs, only
a Trino process restart restored successful catalog access and exact rows.

Evidence: [PR #35](https://github.com/datopsis/lakehouse-integration/pull/35),
[native diagnostic run 47110686445](https://github.com/datopsis/lakehouse-integration/actions/runs/47110686445),
and [D09 evaluation and retained sanitized evidence](../evals/phase-d-d09.md).
Both CPUs recorded zero of eight ordinary post-outage measurements succeeding,
followed by successful restart recovery with exact `[[2]]` rows. The fresh human
identity probe was denied before catalog access and did not establish recovery.
The on-demand D09 profile remains RED for this gap and Sail's inability to consume
vended credentials; broker acceptance does not change those assertions.

Operators should restart Trino after an identity-provider outage. Production
requires two or more Rauthy instances, per the [2026-11-17 decision](../DECISIONS.md).
This guidance does not establish production availability or automatic recovery.
Replacement engines must satisfy the [J2 recovery exit criterion](../JAVA-REMOVAL-ROADMAP.md#j2--close-the-security-write-and-federation-gaps).

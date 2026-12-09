# Identity-provider requirements: Rauthy 0.37.2

Assessment date: 2026-12-09. **32 needs: counts pending the native exchange experiment below.**
No identified gap uniquely requires an own IdP. Some need client/platform work,
operational qualification or an upstream release; a replacement IdP alone would
not fix engine recovery, Sail credential handling or verifier algorithm support.
This is a capability and integration assessment, not production qualification.

`works` means supported at this version, with the evidence type stated in each row;
`works with config` includes required client, deployment or datopsis-authz configuration.
`gap` includes unsupported capability or an observed unmet operational/security need.
Source-supported capability is **not** a runtime pass. No row is labelled
`upstream planned` without a specific upstream commitment.

The runtime image remains the unchanged [images.lock.json](../images.lock.json)
Rauthy wrapper `b3351e41a1ff80e562676e4a67010095bf0306c9`, whose upstream
revision is `fe6bcb95192e8a83c29e2b525bf4960933bea3bd` (0.37.2).
All Rauthy implementation links below are pinned to **v0.37.2**.
The [bake-off](IDP-BAKEOFF.md), [T13](T13.md), [owner decisions](DECISIONS.md),
[D09 branch evidence][d09], [PR #35][pr35] and [rauthy-ubi validation][ubi-validation]
are the starting evidence. Historical tests have different harness/wrapper pins;
read their recorded revisions, not just their verdicts.

| Need | Who needs it | Rauthy 0.37.2 status | Evidence and qualification limit | Remedy / responsibility |
| --- | --- | --- | --- | --- |
| Signed user JWT with issuer, subject, expiry and groups | Trino JWT ingress | works with config | [T13](T13.md): both native CPUs; [token construction][tokens]. Trino explicitly validates issuer/audience/JWKS and maps anchored `sub` to `oidc~…` in [auth_trino.py](../integration/auth_trino.py). RS256 used. | Configure issuer, audience, key URL and mapping; group authorization belongs to authz. |
| Confidential OAuth2 client credentials to Iceberg REST | Trino catalog | works with config | [Bake-off](IDP-BAKEOFF.md) both CPUs; T13 has a distinct `trino-catalog` client. [Token construction][tokens] normally omits machine `sub` unless `CLIENT_CREDENTIALS_MAP_SUB=true`. | Separate secret and machine principal; allow the client audience at Lakekeeper. |
| Renew machine access beyond 900 s without a refresh token | Trino catalog | works with config | [D09][d09] enforcing Trino exact `[[2]]` at 945.442 s amd64 / 948.101 s arm64, later CC at 809.913 / 809.294 s. [Token construction][tokens] provides expiring CC tokens. | Keep #36's exchange-disabled setting; reissue CC. CC grants do not need a refresh token. |
| RFC 8693 refresh with exchange enabled | Trino Iceberg OAuth2 client | gap | [Exchange implementation][exchange], [exchange guide][exchange-guide]: supported but deny by default. Existing [bootstrap](../evaluation/idp/providers.py) omits its grant. New manual `idp-exchange` outcome pending; not yet a runtime pass. | Correct flow/resource configuration; measure actual Iceberg request and response. See experiment below. |
| Recover existing catalog sessions after IdP outage | Trino catalog | gap | [D09][d09]: exchange-disabled ordinary Trino returns Rauthy CC HTTP 400 after outage on both CPUs; engine restart restores exact rows. Fresh human query was denied by OPA before catalog, so it proves nothing about fresh catalog recovery. | Diagnose client refresh/recovery and token endpoint errors. Engine restart is an observed workaround, not an IdP feature fix. |
| OIDC discovery, public JWKS, signed JWT validation | Lakekeeper | works | [Bake-off](IDP-BAKEOFF.md): valid/human/machine JWTs accepted, expired/wrong-key/unsigned rejected on both CPUs. [JWKS][jwks]. | Configure real TLS trust; Lakekeeper's verifier owns validation. |
| Explicit audience acceptance and rejection | Lakekeeper | works with config | Bake-off changes only expected audience and rejects genuine wrong-audience tokens. [Client API][clients] has `default_aud` and `allowed_resources`; [tokens][tokens] sets audience. T13 accepts enumerated machine clients. | Maintain an explicit consumer audience list; no wildcard acceptance. |
| Separate per-team machine identities | Sail + broker | works with config | [D09][d09] distinct team clients/principals, secrets and successful broker cases on both CPUs. [Client API][clients], [tokens][tokens] supply client `sub`/`azp` and optional claims. | Per-team clients, map machine `sub`, provision grants and renewal identity in authz. |
| Bind renewal/issued identity to `azp`, subject and team | Token broker | works with config | [tokens][tokens] emits `azp`; [D09][d09] broker wrong-team/refusal tests. This is a broker validation requirement, not proof that a JWT group claim is current. | Enforce allowed client/subject/team in datopsis-authz broker; Rauthy issues claims. |
| Native token lifecycle and usable storage credentials | Sail 0.7.3 | gap | [Bake-off](IDP-BAKEOFF.md): static/file bearer only, no native CC provider; external token-file control passes. [D09][d09]: broker replaces tokens but Sail subsequently fails `no credentials found in chain`. | Our broker supplies token files; Sail needs qualified credential-provider/vending support. Changing IdP does not supply an absent Sail feature. |
| Validate gateway/serve/broker bearer JWTs | datopsis-authz | works with config | T13 validates real JWT ingress; [D09][d09] adds broker/gateway paths. [tokens][tokens] produces standard signed JWTs. Authz owns issuer, audience, algorithm, expiry and identity checks. | Configure pinned JWKS/issuer/audiences; keep negative checks in authz. |
| Read current user groups through a least-privilege API | datopsis-authz | works with config | [Users API][users] `GET /users/{id}`, `Users/read`; [API keys][api-keys]. T13's separate reader key exercises it. | Configure Users/read only and verified TLS; service reads current user, not stale JWT groups. |
| Group removal takes effect within seconds | datopsis-authz | works with config | [T13](T13.md): old-token group revocation under 5 s on both CPUs; [DECISIONS](DECISIONS.md) specifies ~250 ms cache and fail closed. Rauthy [Users API][users] provides current state. | Our authz live lookup enforces bound. Offline JWT validation alone permits the old token until expiry; STS sessions have their own deadline. |
| Fail closed when live group lookup is unavailable | datopsis-authz | works with config | T13 IdP outage denies catalog, Trino and Sail and requires recovery. D09 exposes a later Trino catalog recovery failure, separately above. [Users API][users] is the dependency. | Maintain fail-closed authz behavior; deploy IdP redundancy for availability. |
| Obtain and use catalog machine tokens | PyIceberg | works with config | [Bake-off](IDP-BAKEOFF.md) native CC + exact list/read on both CPUs; T13 distinct `pyiceberg-service` client. [tokens][tokens]. | Set token endpoint, secret, scope, CA, machine subject and audience; storage delegation remains explicit. |
| Refresh retained clients across token expiry | PyIceberg | works with config | [D3 evidence](evals/phase-d-d3.md) includes the shared 900 s window and exact read/expiry evidence; [tokens][tokens] exposes lifetime. No new PyIceberg runtime in this experiment. | Use tested CC lifecycle; do not treat a manually supplied static bearer as a renewable grant. |
| Authorization code + S256 PKCE | Human login | works with config | [Bake-off](IDP-BAKEOFF.md) actual authorization endpoint, state, nonce and S256 on both CPUs; [client fields][clients] include challenges/flows. | Register callback URI and S256; no password-grant substitute. |
| Passkeys/WebAuthn | Human login | works | [Pinned passkey configuration][passkeys] and [passkey implementation][passkey-source]. No hardware authenticator ceremony in lakehouse CI. | Configure RP ID/origin and validate user enrollment/recovery operationally. |
| Require MFA on sensitive clients | Human login | works with config | [Client API][clients] `force_mfa`; [passkey configuration][passkeys]. Fixture sets false; enforced MFA was not exercised here. | Enable policy and qualify enrollment, lost-device recovery and admin access. |
| Session lifetime, logout and renewal | Human login | works with config | [Session configuration][sessions]; discovery in committed T13 evidence has logout/revocation endpoints. Token/session expiry is distinct from live authorization revocation. | Set cookie/session/refresh lifetimes; application sessions and offline tokens need their own expiry/revocation handling. |
| Publish signing keys over verified TLS | Operations | works | [Bake-off](IDP-BAKEOFF.md) genuine JWKS fetch and TLS negatives, both CPUs; [JWKS guide][jwks]. | Monitor endpoint and TLS certificate lifetime. |
| Rotate signing keys with verifier continuity | Operations | works | Bake-off: new public key appears and live Lakekeeper accepts newly signed tokens on both CPUs; [JWKS guide][jwks] documents monthly default rotation and 30-day old-key retention. Trino/broker rotation not newly tested. | Qualify each verifier's cache refresh and overlapping-key lifetime. |
| HA with durable shared state | Operations | works with config | [HA guide][ha]: Hiqlite Raft/cache, persistent state even with PostgreSQL; recommends 3 or 5 replicas. Single-node CI is not HA evidence. | Deploy and failover-test quorum, TLS, storage and PostgreSQL HA. Owner's 2+ minimum is not itself a quorum design. |
| Defined outage behavior | Operations | works with config | T13 proves single-node outage fail closed/recovery; [HA guide][ha]. Existing offline verifiers may use cached JWKS until key/token expiry; authz live lookup intentionally denies. D09 Trino exception is a gap above. | Document availability versus revocation semantics; qualify HA, partitions and restart recovery. |
| Identity events and downstream audit | Operations | works with config | [Events API][events] query + SSE; [exchange source][exchange] has configurable `TokenIssued` event with grant/client identity. T13's durable decision audit belongs to authz, not Rauthy. | Enable required token/security events and ship to durable retention; no measured delivery/completeness guarantee here. |
| Provision clients, users and least-privilege administration | Operations | works with config | [Client API source][client-api], [Users API][users], [API keys][api-keys]; fixture bootstraps and reads/updates users. Diagnostic reads back client exchange configuration via API. | Dedicated scoped keys, rotation, protected secrets and audited change workflow. |
| Backup/restore PostgreSQL and encryption material | Operations | works with config | [Backup guide][backup]: Rauthy does not back up PostgreSQL; use PostgreSQL tooling. Hiqlite has separate automatic/local/S3 restore support. [rauthy-ubi validation][ubi-validation] explicitly excludes recovery qualification. | Back up PostgreSQL, encryption keys/config and required cluster state; restore-test. No backup/restore test claimed. |
| SvelteKit shipped vulnerability resolved | Security posture | gap | [rauthy-ubi #3][ubi3]: both native image gates block HIGH CVE-2026-128120 / GHSA-3r8g-jcqq-3p5j, fixed in SvelteKit 3.1.1. [Owner decision](DECISIONS.md): wait for Rauthy release; no main pin/exemption. | Upstream release with corrected frontend lock; reviewed wrapper repin. Functional passes do not clear scanner gate. |
| Fixable shipped RustSec findings resolved | Security posture | gap | [rauthy-ubi #4][ubi4], run 46092389669: both CPUs 43 advisory IDs / 44 package matches with patches; 2 shipped no-patch report-only, 9 build-only/unselected report-only. Historical database snapshot, not a fresh scan. | Upstream dependency updates/release; preserve shipped advisory gate regardless of severity/type. No local/upstream changes made here. |
| Rebuild pinned image despite FIDO MDS feed publication | Security posture | gap | [rauthy-ubi #3][ubi3] and [artifact acquisition][acquisition]: mutable latest-only URL, serial 304 lock; older pins fail on hash/freshness, cache hits still need fresh CRLs. This is build availability, not evidence of broken login. | Reviewed feed-lock refresh on release tempo, exact-key verified cache and bounded retries. Owner forbids mirror/feed copy; no integrity bypass. |
| Classical interoperable JWT signing | Post-quantum assessment | works | [Algorithm enum][oidc] supports RS256, RS384, RS512, EdDSA and Ed25519 (same Ed25519 primitive, different JOSE identifiers). [JWKS guide][jwks] omits newer Ed25519 spelling; source is authoritative. RS256 was tested. | Configure an algorithm all consumers support; no ECDSA/ES256 in this enum. Classical algorithms are not post-quantum. |
| Post-quantum JWT signatures | Post-quantum assessment | gap | [Pinned enum][oidc] has no ML-DSA. [RFC 9964][ml-dsa] specifies ML-DSA JOSE/COSE; [IANA registry][jose-registry] registers ML-DSA-44/65/87. Standardization does not establish support in our pinned IdP or verifiers. | Upstream IdP + every consumer/JWK library need compatible implementation and qualification. An own signer alone cannot close end-to-end gap. No upstream implementation promise located. |

## Token-exchange experiment and earlier 400s

[PR #36](https://github.com/datopsis/lakehouse-integration/pull/36), merged as
`a5eb24a`, keeps `iceberg.rest-catalog.oauth2.token-exchange-enabled=false`
for T13. This assessment does not change its default or the required Integration
fixture. `idp-exchange` is an explicit manual option in the existing T13 workflow,
running identical code on native amd64 and arm64 with the same image pins.

The diagnostic provisions a confidential `trino-catalog` client, enables
`urn:ietf:params:oauth:grant-type:token-exchange` in `flows_enabled`, sets
`allowed_resources=["lakekeeper"]` through the client API, reads back both settings
and the 900 s lifetime, and first sends a direct access-token exchange with that
target. Bootstrap alone is insufficient for this configuration: the pinned
[bootstrap INSERT][bootstrap] does not populate `allowed_resources`.

A verified-TLS observer forwards Trino token requests unchanged to Rauthy. It
retains grant/target/scope, status, selected decoded claims, timestamps and redacted
error bodies; never bearer tokens, client secrets or Authorization headers.
The same JVM/catalog session repeatedly reads exact `[[11]]` past 900 s;
only the human ingress JWT is renewed. Any error fails the diagnostic and is
retained. The observer stops before fixture teardown. It changes the endpoint's
network hop, so it is not a reproduction of D09's direct-hop outage.

| New experiment | amd64 | arm64 |
| --- | --- | --- |
| Direct allow-listed exchange status / error body | Not yet run | Not yet run |
| Trino exchange request status / error body | Not yet run | Not yet run |
| Exact rows from retained JVM after 900 s | Not yet run | Not yet run |

The original client configuration **does omit the exchange grant**, so its 400 is
consistent with deny-by-default. It is not evidence that Rauthy lacks RFC 8693.
Without that original response body, it is not possible to prove that this was the
only cause. Lack of an allow-list matters when a target is requested; the
[source][exchange] permits an omitted target and rejects requests containing both
`resource` and `audience`. The later D09 CC 400 is a different unresolved failure.

The [0.36.1 release notes][release] explicitly announce exchange support.
The supplied reference “#1649” is misleading: [that PR][upstream1649] is titled
“fix(users): upgrade session to MFA after passkey registration”; it is not the
exchange implementation PR. The pinned source and release notes establish support.

For this connector's existing CC identity, exchanging its own token does not
introduce a human identity or a new team boundary. [Token construction][tokens]
uses the exchanging client as machine subject/`azp` (with subject mapping enabled).
A requested target can select audience; scope can only narrow the subject scopes.
An `actor_token` can add `act`, but our connector configuration does not supply
one. Configured issuance events distinguish the grant type, offering diagnostic
audit value. There is no exchange refresh token and no `may_act`; renewal still
needs a valid source access token or a fresh CC grant. Those limitations matter
for future delegation designs, not just configuring a boolean.

## Limits

No Rauthy upgrade, dependency addition, production mutation, other-repo change,
security exemption, settings/secrets change or upstream post. No hardware MFA,
HA/failover, production load, backup restore, audit-delivery guarantee, full
end-to-end PQ verifier test or new scanner run is claimed. Historical security
counts have their cited database/run dates. Source inspection is separated from
native runtime evidence. There is no architectural topology change requiring a
new as-built diagram; the observer is disposable diagnostic instrumentation only.

[tokens]: https://github.com/sebadob/rauthy/blob/v0.37.2/src/service/src/token_set.rs
[exchange]: https://github.com/sebadob/rauthy/blob/v0.37.2/src/service/src/oidc/grant_types/token_exchange.rs
[exchange-guide]: https://github.com/sebadob/rauthy/blob/v0.37.2/book/src/work/token_exchange.md
[clients]: https://github.com/sebadob/rauthy/blob/v0.37.2/src/api_types/src/clients.rs
[client-api]: https://github.com/sebadob/rauthy/blob/v0.37.2/src/api/src/clients.rs
[bootstrap]: https://github.com/sebadob/rauthy/blob/v0.37.2/src/data/src/migration/bootstrap/clients.rs
[users]: https://github.com/sebadob/rauthy/blob/v0.37.2/src/api/src/users.rs
[api-keys]: https://github.com/sebadob/rauthy/blob/v0.37.2/book/src/work/api_keys.md
[jwks]: https://github.com/sebadob/rauthy/blob/v0.37.2/book/src/work/jwks.md
[ha]: https://github.com/sebadob/rauthy/blob/v0.37.2/book/src/config/ha.md
[backup]: https://github.com/sebadob/rauthy/blob/v0.37.2/book/src/config/backup.md
[events]: https://github.com/sebadob/rauthy/blob/v0.37.2/src/api/src/events.rs
[passkeys]: https://github.com/sebadob/rauthy/blob/v0.37.2/book/src/config/passkeys.md
[passkey-source]: https://github.com/sebadob/rauthy/blob/v0.37.2/src/data/src/entity/webauthn/passkey.rs
[sessions]: https://github.com/sebadob/rauthy/blob/v0.37.2/book/src/config/sessions.md
[oidc]: https://github.com/sebadob/rauthy/blob/v0.37.2/src/api_types/src/oidc.rs#L551
[d09]: https://github.com/datopsis/lakehouse-integration/blob/abf30a297927cd0dc732f16cc2c38b0d83ea2afd/docs/evals/phase-d-d09.md
[pr35]: https://github.com/datopsis/lakehouse-integration/pull/35
[ubi-validation]: https://github.com/datopsis/rauthy-ubi/blob/b3351e41a1ff80e562676e4a67010095bf0306c9/docs/VALIDATION.md
[ubi3]: https://github.com/datopsis/rauthy-ubi/pull/3
[ubi4]: https://github.com/datopsis/rauthy-ubi/pull/4
[acquisition]: https://github.com/datopsis/rauthy-ubi/blob/b3351e41a1ff80e562676e4a67010095bf0306c9/docs/ARTIFACT-ACQUISITION.md
[release]: https://github.com/sebadob/rauthy/releases/tag/v0.36.1
[upstream1649]: https://github.com/sebadob/rauthy/pull/1649
[ml-dsa]: https://www.rfc-editor.org/rfc/rfc9964.html
[jose-registry]: https://www.iana.org/assignments/jose/jose.xhtml

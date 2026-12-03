"""D09-only Trino client-credentials renewal and server-side Rauthy evidence.

No token body/header tracing: Rauthy's existing TokenIssued events contain only
client ID, flow and time. Only the fixture supervisor gets Events/Clients read.
"""

import re
import subprocess
import time
from unittest.mock import patch

EXCHANGE = "iceberg.rest-catalog.oauth2.token-exchange-enabled"
CLIENT = "trino-catalog"
TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"


def properties(text):
    return dict(
        (key.strip(), value.strip())
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#") and "=" in line
        for key, value in [line.split("=", 1)]
    )


def rest_catalog(text):
    values = properties(text)
    return (
        values.get("connector.name") == "iceberg" and values.get("iceberg.catalog.type") == "rest"
    )


def client_credentials_only(text):
    if not rest_catalog(text):
        return text
    lines = text.splitlines()
    positions = [
        i
        for i, line in enumerate(lines)
        if "=" in line
        and not line.lstrip().startswith("#")
        and line.split("=", 1)[0].strip() == EXCHANGE
    ]
    assert len(positions) <= 1, "duplicate Trino token-exchange property"
    if positions:
        lines[positions[0]] = EXCHANGE + "=false"
    else:
        lines.append(EXCHANGE + "=false")
    return "\n".join(lines) + "\n"


def observation_access(keys):
    operators = [key for key in keys if key["name"] == "bakeoff"]
    assert len(operators) == 1, "unique fixture supervisor key required"
    for group in ("Events", "Clients"):
        assert not any(access["group"] == group for access in operators[0]["access"])
        operators[0]["access"].append({"group": group, "access_rights": ["read"]})
    return keys


def grant_events(events, started_ms):
    assert isinstance(events, list), "Rauthy events response must be a list"
    selected = []
    for event in events:
        assert event["typ"] == "TokenIssued", "unexpected Rauthy event type"
        timestamp = event["timestamp"]
        assert type(timestamp) is int and timestamp > 0, "invalid Rauthy event timestamp"
        text = event.get("text") or ""
        if timestamp < started_ms or not text.startswith(CLIENT + " ("):
            continue
        match = re.fullmatch(re.escape(CLIENT) + r" \(([^)]+)\) ?", text)
        assert match, "unexpected Rauthy machine grant event format"
        assert match[1] in ("client_credentials", TOKEN_EXCHANGE), "unexpected machine grant flow"
        assert isinstance(event["id"], str) and event["id"], "missing Rauthy event ID"
        selected.append(
            {"id": event["id"], "timestamp_ms": timestamp, "client": CLIENT, "grant_type": match[1]}
        )
    return sorted(selected, key=lambda event: (event["timestamp_ms"], event["id"]))


def verify_renewal(events, ttl_s, query_at_ms, query_finished_ms, response, exchange_errors):
    assert type(ttl_s) is int and 0 < ttl_s <= 900, "invalid catalog token TTL"
    assert events and all(e["grant_type"] == "client_credentials" for e in events), (
        "Trino must use Rauthy client_credentials only"
    )
    first = events[0]["timestamp_ms"]
    assert query_at_ms > first + ttl_s * 1000, (
        "Trino query did not start strictly after first token TTL"
    )
    # Exclude startup requests and the supervisor's early impersonation controls.
    # A real renewal may be before exp; do not require it to wait until expiry.
    renewals = [
        e for e in events[1:] if first + ttl_s * 500 < e["timestamp_ms"] <= query_finished_ms
    ]
    assert renewals, "no later Rauthy client_credentials renewal event"
    assert response == {"rows": [[2]]}, (
        "post-TTL Trino exact-row query failed; see retained response"
    )
    assert not exchange_errors, "Rauthy refused token exchange; see retained evidence"
    return renewals


class Renewal:
    def __init__(self, common, diagnostics=None):
        self.common = common
        self.instances = []
        self.diagnostics = diagnostics

    def start(self, module, original, catalog, key, tokens, *args, **kwargs):
        provider = catalog.provider
        client = provider.http.json(
            "GET", provider.base + "/auth/v1/clients/" + CLIENT, headers=provider.admin
        )
        ttl = client["access_token_lifetime"]
        assert type(ttl) is int and 0 < ttl <= 900, "invalid Rauthy catalog-client TTL"
        started_ms = time.time_ns() // 1_000_000
        previous_write = module.write
        endpoint = (
            self.diagnostics.endpoint(provider, len(self.instances)) if self.diagnostics else None
        )

        def write(path, data):
            if (
                path.parent.name == "catalog"
                and path.suffix == ".properties"
                and isinstance(data, str)
            ):
                data = client_credentials_only(data)
                if endpoint and rest_catalog(data):
                    key = "iceberg.rest-catalog.oauth2.server-uri="
                    assert data.count(key) == 1
                    data = re.sub(re.escape(key) + r"[^\n]+", key + endpoint, data)
            if self.diagnostics and path.name == "node.properties":
                from phase_d09_diagnostics import OAUTH_LOG

                previous_write(path.parent / "log.properties", OAUTH_LOG)
            return previous_write(path, data)

        with patch.object(module, "write", write):
            sql, evidence = original(catalog, key, tokens, *args, **kwargs)
        directory = (
            self.common.WORK
            / ("trino-s2-" + kwargs.get("mode", args[0] if args else "batch"))
            / "catalog"
        )
        configs = []
        for path in sorted(directory.glob("*.properties")):
            text = self.common.run("sudo", "cat", path)
            if rest_catalog(text):
                assert properties(text).get(EXCHANGE) == "false", (
                    "unconfigured REST catalog: " + path.name
                )
                configs.append(path.name)
        assert configs, "no Trino Iceberg REST catalog checked"
        self.instances.append(
            {
                "started_ms": started_ms,
                "ttl_s": ttl,
                "catalogs": configs,
                "provider": provider,
                "sql": sql,
                "tokens": tokens,
            }
        )
        return sql, evidence

    def check(self, index, c):
        from phase_d3 import sanitized_measurement_response

        entry = self.instances[index]
        provider = entry["provider"]
        # Human ingress is a separate short-query fixture control. Keep the
        # engine/catalog instance retained; renew no catalog token ourselves.
        for user in entry["tokens"]:
            fresh = self.common.secret(provider.human()["access_token"])
            assert "oidc~" + self.common.decode(fresh)[1]["sub"] == user
            entry["tokens"][user] = fresh
        queried_at = time.time_ns() // 1_000_000
        response = entry["sql"](
            c.state["alice"], "SELECT count(*) FROM iceberg.d1." + ("a" if index == 0 else "people")
        )

        finished_at = time.time_ns() // 1_000_000
        result = {
            "catalogs": entry["catalogs"],
            "token_exchange_enabled": False,
            "actual_rauthy_ttl_s": entry["ttl_s"],
            "query_started_ms": queried_at,
            "query_finished_ms": finished_at,
            "query_response": sanitized_measurement_response(response, self.common.clean),
        }
        c.results.setdefault("trino_renewal", {})[str(index)] = result
        c.save()  # A missing/delayed event API must not discard the query error.

        def events():
            raw = provider.http.json(
                "POST",
                provider.base + "/auth/v1/events",
                headers=provider.admin,
                json={
                    "from": entry["started_ms"] // 1000 - 1,
                    "until": int(time.time()) + 1,
                    "level": "info",
                    "typ": "TokenIssued",
                },
            )
            return grant_events(raw, entry["started_ms"])

        observed = events()
        result["rauthy_events"] = observed
        c.save()
        if not observed or not any(
            e["timestamp_ms"] > observed[0]["timestamp_ms"] + entry["ttl_s"] * 500
            for e in observed[1:]
        ):
            # TokenIssued persistence is asynchronous. Poll only the read-only
            # event API; never repeat or turn a failed query into a success.
            def persisted():
                rows = events()
                result["rauthy_events"] = rows
                c.save()
                return (
                    rows
                    if rows
                    and any(
                        e["timestamp_ms"] > rows[0]["timestamp_ms"] + entry["ttl_s"] * 500
                        for e in rows[1:]
                    )
                    else None
                )

            observed = self.common.wait(persisted, 10)
        logs = subprocess.run(
            ["docker", "logs", "--since", str(entry["started_ms"] / 1000), provider.container],
            capture_output=True,
            text=True,
            check=True,
        )
        refused = [
            self.common.clean(line)[:500]
            for line in (logs.stdout + logs.stderr).splitlines()
            if TOKEN_EXCHANGE in line and ("400" in line or "flow is not allowed" in line)
        ]
        result.update(rauthy_events=observed, token_exchange_400=refused)
        if observed:
            result["first_token_expires_at_ms"] = (
                observed[0]["timestamp_ms"] + entry["ttl_s"] * 1000
            )
        c.save()  # Preserve failed response/evidence before any assertion.
        renewed = verify_renewal(
            observed, entry["ttl_s"], queried_at, finished_at, response, refused
        )
        return {
            **result,
            "renewal_events": renewed,
            "engine": "ordinary" if index == 0 else "enforcing",
        }

"""Manual-only RFC 8693 diagnostic using unchanged T13 pins and disposable services."""

import json
import os
import ssl
import threading
import time
import traceback
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import parse_qs

from auth_fixture import ROOT, cleanup, load

EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
ACCESS = "urn:ietf:params:oauth:token-type:access_token"


def claims(common, token):
    value = common.decode(token)[1]
    return {
        k: value[k]
        for k in ("iss", "sub", "azp", "aud", "scope", "iat", "exp", "act")
        if k in value
    }


@contextmanager
def observer(common, provider, events):
    """TLS forwarding on the private bridge; retain metadata and sanitized errors only."""
    from fixture import leaf

    network = json.loads(common.run("docker", "network", "inspect", common.NETWORK))[0]
    address = network["IPAM"]["Config"][0]["Gateway"]
    hostname = "exchange-observer"
    tls = leaf(hostname)
    key = common.WORK / "observer-key.pem"
    common.write(key, common.run("sudo", "cat", tls / "key.pem"))
    endpoint = provider.discovery["token_endpoint"]

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            params = parse_qs(body.decode())
            event = {
                "time": time.time(),
                "grant_type": params.get("grant_type", [None])[0],
                "audience": params.get("audience"),
                "resource": params.get("resource"),
                "scope": params.get("scope"),
            }
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            if self.headers.get("Authorization"):
                headers["Authorization"] = self.headers["Authorization"]
            try:
                response = common.HTTPS(provider.ca).request(
                    "POST", endpoint, data=body, headers=headers
                )
                status, content = response.status_code, response.content
                event["status"] = status
                if status == 200:
                    payload = response.json()
                    event["claims"] = claims(common, payload["access_token"])
                    event["refresh_token_returned"] = "refresh_token" in payload
                else:
                    event["error_body"] = common.clean(response.text)
            except Exception as exc:
                status, content = 502, b'{"error":"observer_upstream_unavailable"}'
                event.update(status=status, transport_error=type(exc).__name__)
            events.append(event)
            common.save("token-endpoint.json", events)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

    server = ThreadingHTTPServer((address, 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tls / "cert.pem", key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"https://{hostname}:{server.server_port}/token", hostname, address
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        key.unlink(missing_ok=True)


def exercise(common, fixture, result):
    import auth_trino
    import pyarrow as pa

    original = fixture.Rauthy.config_rauthy

    def config(provider):
        value = original(provider)
        path = provider.path / "bootstrap/clients.json"
        clients = json.loads(path.read_text())
        clients.append({**clients[0], "id": "trino-catalog", "name": "trino-catalog"})
        common.write(path, clients)
        path = provider.path / "bootstrap/api_keys.json"
        keys = json.loads(path.read_text())
        keys[0]["access"].append({"group": "Clients", "access_rights": ["read", "update"]})
        common.write(path, keys)
        return value

    def record(name, fn, required=False):
        result["setup"][name] = fn()
        common.save("results.json", result)

    with patch.object(fixture.Rauthy, "config_rauthy", config):
        catalog, operator, key = fixture.setup(
            os.environ["INTEGRATION_ARCH"],
            record,
            machine_principals=("oidc~trino-catalog",),
            extra_catalog_audiences=("trino-catalog",),
        )
    provider = catalog.provider
    url = provider.base + "/auth/v1/clients/trino-catalog"
    client = provider.http.json("GET", url, headers=provider.admin)
    client["flows_enabled"].append(EXCHANGE)
    client["allowed_resources"] = ["lakekeeper"]
    provider.http.json("PUT", url, headers=provider.admin, json=client, statuses=(200, 202))
    effective = provider.http.json("GET", url, headers=provider.admin)
    assert effective["confidential"] and EXCHANGE in effective["flows_enabled"]
    assert effective["allowed_resources"] == ["lakekeeper"]
    assert effective["access_token_lifetime"] == 900
    result["client"] = {
        k: effective[k]
        for k in (
            "id",
            "confidential",
            "flows_enabled",
            "allowed_resources",
            "access_token_lifetime",
        )
    }

    # Direct control exercises the allow-listed target even if Iceberg omits it.
    subject = provider.token("trino-catalog")
    response = provider.http.request(
        "POST",
        provider.discovery["token_endpoint"],
        data={
            "grant_type": EXCHANGE,
            "client_id": "trino-catalog",
            "client_secret": provider.client_secrets["trino-catalog"],
            "subject_token": subject,
            "subject_token_type": ACCESS,
            "audience": "lakekeeper",
            "scope": "openid profile",
        },
    )
    result["direct_exchange"] = {
        "status": response.status_code,
        "subject_claims": claims(common, subject),
    }
    if response.status_code == 200:
        payload = response.json()
        common.secret(payload["access_token"])
        result["direct_exchange"].update(
            claims=claims(common, payload["access_token"]),
            refresh_token_returned="refresh_token" in payload,
        )
    else:
        result["direct_exchange"]["error_body"] = common.clean(response.text)
    common.save("results.json", result)

    admin = catalog.pyiceberg(operator)
    admin.create_namespace("exchange")
    table = admin.create_table("exchange.sample", schema=pa.schema([pa.field("id", pa.int64())]))
    table.append(pa.Table.from_pylist([{"id": 11}]))
    namespace = "namespace:" + admin.load_namespace_properties("exchange")["namespace_id"]
    fixture.grant(catalog, key, "user:oidc~trino-catalog", "select", namespace)
    fixture.grant(catalog, key, "group:lake-readers", "select", namespace)
    catalog.http.request(
        "POST",
        "https://cedar:8443/mutate",
        headers={"Authorization": "Bearer " + key},
        json={
            "op": "bind_trino",
            "name": ["iceberg", "exchange", "sample"],
            "binding": {"resource": {"kind": "Table", "id": str(table.metadata.table_uuid)}},
        },
    ).raise_for_status()
    human = common.secret(provider.human()["access_token"])
    user = "oidc~" + common.decode(human)[1]["sub"]
    tokens = {user: human}
    events = []
    original_container = auth_trino.container
    with observer(common, provider, events) as (endpoint, hostname, address):

        def container(*args, **kwargs):
            kwargs["extra"] = [*kwargs.get("extra", ()), "--add-host", f"{hostname}:{address}"]
            return original_container(*args, **kwargs)

        with (
            patch.dict(provider.discovery, token_endpoint=endpoint),
            patch.object(auth_trino, "container", container),
        ):
            sql, result["trino"] = auth_trino.start(
                catalog,
                common.run("sudo", "cat", common.WORK / "trino-key").strip(),
                tokens,
                token_exchange=True,
            )
        result["queries"] = []
        deadline = time.time() + 945
        while True:
            # Renew only ingress human JWT; the catalog OAuth session and JVM stay alive.
            if common.decode(tokens[user])[1]["exp"] - time.time() < 90:
                tokens[user] = common.secret(provider.human()["access_token"])
            result["queries"].append(
                {"time": time.time(), "result": sql(user, "SELECT id FROM iceberg.exchange.sample")}
            )
            common.save("results.json", result)
            if time.time() >= deadline:
                break
            time.sleep(30)
        result["token_endpoint"] = events
    initial = next(
        e for e in events if e["grant_type"] == "client_credentials" and e["status"] == 200
    )
    result["age_after_initial_issuance"] = result["queries"][-1]["time"] - initial["claims"]["iat"]
    result["outcome"] = (
        "works" if all(q["result"] == {"rows": [[11]]} for q in result["queries"]) else "other"
    )
    assert result["age_after_initial_issuance"] > 900
    assert any(e["grant_type"] == EXCHANGE for e in events), "Trino never attempted exchange"
    assert result["direct_exchange"]["status"] == 200, result["direct_exchange"]
    assert result["outcome"] == "works", "See exact query results and token-endpoint error bodies"
    assert any(e["grant_type"] == EXCHANGE and e["status"] == 200 for e in events)


def main():
    common, fixture = load("idp-exchange")
    result = {
        "architecture": os.environ["INTEGRATION_ARCH"],
        "run": os.environ["RUN_URL"],
        "pins": json.loads((ROOT / "images.lock.json").read_text()),
        "setup": {},
        "outcome": "other",
    }
    try:
        exercise(common, fixture, result)
    except Exception:
        result["error"] = traceback.format_exc()
        raise
    finally:
        common.save("results.json", result)
        cleanup(common)


if __name__ == "__main__":
    main()

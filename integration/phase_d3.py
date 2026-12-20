"""On-demand D3: engines against the catalog gateway with per-issue STS sessions.

Reuses D2's gateway fixture unchanged, except Lakekeeper's STS credential cache
is OFF (owner decision 2026-12-01): every issuance is a fresh session. Trino's
protected-table path uses a private enforcing listener and the branch-only
trino-ubi client keystore. Sail 0.7.3 is observed with no static key and never
given one.
"""

import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

import auth_fixture
import phase_d1 as d1
import phase_d2 as d2

ROOT = Path(__file__).resolve().parents[1]
SAIL_CASE = "D3_sail_0_7_3"
BEFORE_SAIL = None
DIAGNOSTICS = False
DIAG_EXTRA = None
AFTER_SAIL = None
AFTER_TRINO_MEASUREMENTS = None
AFTER_ENGINE_EXPIRY = None


def TEAM_TOKENS(c):
    return {"a": c.secret(c.tok("d1-reader")), "b": c.secret(c.tok("d1-peer"))}


def sanitized_measurement_response(value, clean):
    """Retain error bodies and unexpected results without credential material."""
    from remote_signing import sanitize

    if isinstance(value, dict):
        return {
            clean(str(key)): (
                "[REDACTED]"
                if re.search(
                    r"authorization|password|secret|token|credential|access[-_]?key", str(key), re.I
                )
                else sanitized_measurement_response(item, clean)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [sanitized_measurement_response(item, clean) for item in value]
    if isinstance(value, str):
        return sanitize(clean(value), ())
    return value


def measurement_outcome(sql, user, statement, clean):
    started = time.monotonic()
    result = sql(user, statement)  # Preserve exception/failure semantics.
    elapsed = time.monotonic() - started
    passed = result == {"rows": [[2]]}
    return elapsed, passed, None if passed else sanitized_measurement_response(result, clean)


def retain_measurement_errors(c, engine, concurrency, outcomes, clean):
    failures = [
        {
            "engine": engine,
            "concurrency": concurrency,
            "attempt": i,
            "response": sanitized_measurement_response(detail, clean),
        }
        for i, (_, passed, detail) in enumerate(outcomes)
        if not passed
    ]
    c.results.setdefault("measurement_errors", []).extend(failures)
    c.save()  # Includes all-failed batches before the unchanged success assertion.


CASES = (
    "D3_per_issue_sessions",
    "D07_direct_clients_no_protected_credentials",
    "D07_connector_certificate_isolation",
    "D07_trino_unprotected_vending",
    SAIL_CASE,
    "D3_measurements",
    "D07_trino_protected_credentials",
    "D07_trino_row_filters_and_masks",
    "D07_trino_impersonation",
    "D07_trino_arbitrary_path",
    "D07_trino_credential_extraction",
    "D3_measurements_trino_enforcing",
    "D08_pyiceberg_expiry",
    "D08_two_teams_expiry",
)
# Trino's protected path uses the reviewed shared client-keystore pin;
# nothing is reported without an attempt.
BLOCKED = {}
# Same rows, filter column and mask column as T13's restricted.people.
PEOPLE = [
    {"id": 1, "region": "eu", "email": "eu@example.test"},
    {"id": 2, "region": "us", "email": "us@example.test"},
    {"id": 3, "region": "eu", "email": "eu2@example.test"},
]
CONNECTOR_NETWORK = "d3-connector"
CONNECTOR_HOST = "connector-gateway"
EXPIRED_CODES = ("InvalidAccessKeyId", "ExpiredToken", "AccessDenied", "InvalidToken")


def gateway_fingerprint(access_key_id):
    """The gateway ledger's one-way session fingerprint (authz e36fc65)."""
    digest = hashlib.sha256(b"datopsis:catalog-issuance:access-key-id:v1\0")
    digest.update(access_key_id.encode())
    return digest.hexdigest()


def refused(result):
    """A probe outcome that grants nothing: TLS refusal, or a 4xx with no secret material."""
    if result.get("outcome") == "tls_refused":
        return True
    return (
        result.get("outcome") == "http"
        and 400 <= result["status"] < 500
        and not (result["credential"] or result["access_token"] or result["bucket_names"])
    )


def percentiles(latencies):
    ordered = sorted(latencies)
    return {
        "p50_ms": ordered[len(ordered) // 2] * 1000,
        "p95_ms": ordered[math.ceil(0.95 * len(ordered)) - 1] * 1000,
        "max_ms": ordered[-1] * 1000,
    }


def seed_people(common, catalog, state, tok, grant):
    """Before the gateway redirect, as D1's seed: a T13-shaped filter/mask table."""
    import pyarrow as pa
    from pyiceberg.catalog.rest import RestCatalog

    writer = RestCatalog(
        "phase-d3-supervisor",
        **{
            "uri": catalog.base + "/catalog",
            "warehouse": d1.WAREHOUSE,
            "token": common.secret(tok("operator")),
            "ssl": {"cabundle": str(catalog.provider.ca)},
            "header.X-Iceberg-Access-Delegation": "vended-credentials",
            "py-io-impl": "pyiceberg.io.fsspec.FsspecFileIO",
        },
    )
    schema = pa.schema(
        [
            pa.field("id", pa.int64()),
            pa.field("region", pa.string()),
            pa.field("email", pa.string()),
        ]
    )
    table = writer.create_table("d1.people", schema=schema)
    table.append(pa.Table.from_pylist(PEOPLE, schema=schema))
    state["ids"]["people"] = str(table.metadata.table_uuid)
    state["keys"]["people"] = d1.object_key(table.metadata.location)
    assert len(set(state["keys"].values())) == len(state["keys"])
    human = common.secret(catalog.provider.human()["access_token"])
    state["alice"] = "oidc~" + common.decode(human)[1]["sub"]
    for subject in (
        "oidc~d1-writer",
        "oidc~d1-reader",
        "oidc~d1-peer",
        "oidc~trino-catalog",
        state["alice"],
    ):
        grant(subject, "people", "select")


def extension(
    common, s1, catalog, state, key, tok, grant, client, results, save, record, profile_credential
):
    seed_people(common, catalog, state, tok, grant)
    state["static"] = sorted(
        {
            d1.fingerprint(catalog.storage.access),
            d1.fingerprint(profile_credential["aws-access-key-id"]),
        }
    )
    d2.INITIAL_CACHE = False
    d2.AFTER_SETUP = lambda ctx: cases(common, ctx)
    return d2.qualification(
        common,
        s1,
        catalog,
        state,
        key,
        tok,
        grant,
        client,
        results,
        save,
        record,
        profile_credential,
    )


def cases(common, c):  # noqa: C901 - one linear qualification script
    import botocore.session
    from botocore.config import Config
    from botocore.exceptions import ClientError
    from fixture import container

    run, secret, catalog, state, record = c.run, c.secret, c.catalog, c.state, c.record
    storage = catalog.storage
    meter = d2.METER
    shared = {}

    def sql_json(query):
        return json.loads(
            run(
                "docker",
                "exec",
                "fga-postgres",
                "psql",
                "-XAt",
                "-h",
                "/tmp",
                "-U",
                "postgres",
                "-d",
                "openfga",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                query,
            )
        )

    def ledger(since=0):
        """Issuance ledger rows after id `since`; one-way fingerprints only."""
        return sql_json(
            "SELECT COALESCE(json_agg(row_to_json(t) ORDER BY t.id),'[]'::json) FROM ("
            "SELECT id, table_uuid, principal, identity_kind, scope, route, issued_at, "
            "expires_at, session_fingerprint FROM authz_credential_issuance WHERE id > "
            + str(int(since))
            + ") t"
        )

    def ledger_head():
        return int(sql_json("SELECT COALESCE(max(id),0) FROM authz_credential_issuance"))

    def s3_for(credential):
        return botocore.session.Session().create_client(
            "s3",
            endpoint_url=storage.endpoint,
            region_name="local",
            verify=str(storage.ca),
            aws_access_key_id=credential["access"],
            aws_secret_access_key=credential["secret"],
            aws_session_token=credential["token"],
            config=Config(
                s3={"addressing_style": "path"},
                retries={"max_attempts": 1},
                connect_timeout=5,
                read_timeout=15,
            ),
        )

    def storage_denied(fn, codes=("AccessDenied",)):
        try:
            fn()
        except ClientError as exc:
            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
            code = exc.response["Error"].get("Code")
            assert status == 403 and code in codes, exc.response["Error"]
            return f"{status} {code}"
        raise AssertionError("Storage request outside the vended scope succeeded")

    def pyiceberg(request, timeout=600):
        """The scrubbed real PyIceberg process; its environment has no key source."""
        request = {
            "uri": catalog.base + "/catalog",
            "warehouse": d1.WAREHOUSE,
            "forbidden_fingerprints": state["static"],
            **request,
        }
        with tempfile.TemporaryDirectory() as home:
            completed = subprocess.run(
                [sys.executable, "-I", str(ROOT / "integration/phase_d1_client.py")],
                input=json.dumps(request),
                capture_output=True,
                text=True,
                env=d1.scrubbed_env(catalog.provider.ca, home),
                timeout=timeout,
            )
        if completed.returncode:
            raise RuntimeError(common.clean(completed.stderr[-4000:]))
        return json.loads(completed.stdout)

    def probes(items, private=False):
        command = [ROOT / ".venv/bin/python", ROOT / "integration/phase_d3_probe.py"]
        if private:
            result = c.private_command(command, input=json.dumps(items))
            assert result.returncode == 0, result.stderr[-2000:]
            return json.loads(result.stdout)
        return json.loads(run(*command, input=json.dumps(items)))

    def snapshot():
        return catalog.http.json(
            "POST",
            "https://cedar:8443/snapshot",
            headers={"Authorization": "Bearer " + c.key},
            json={},
        )

    # T13's exact filter column and mask column, applied after catalog binding.
    people = {"kind": "Table", "id": state["ids"]["people"]}
    c.mutate(
        {
            "op": "bind_trino",
            "name": ["iceberg", "d1", "people"],
            "binding": {"resource": people, "region_column": "region", "sensitive_column": "email"},
        }
    )
    c.mutate({"op": "set_region", "principal": state["alice"], "region": "eu"})
    protected = snapshot()["catalog"][people["id"]]
    assert protected["classification"] == "enforcing_engine_only", protected

    # ------------------------------------------------------ per-issue sessions
    def per_issue():
        backend = json.loads(run("docker", "inspect", catalog.backend))[0]
        assert "LAKEKEEPER__CACHE__STC__ENABLED=false" in backend["Config"]["Env"]
        head, calls = ledger_head(), meter.calls
        issued = [c.issue("a", who)[0] for who in ("d1-reader", "d1-reader", "d1-peer")]
        sts_calls = meter.calls - calls
        fingerprints = [credential["fingerprint"] for credential in issued]
        assert len(set(fingerprints)) == 3, "a session was shared between issuances"
        assert sts_calls == 3, sts_calls
        rows = ledger(head)
        recorded = {row["session_fingerprint"]: row for row in rows}
        for credential, who in zip(issued, ("d1-reader", "d1-reader", "d1-peer"), strict=True):
            row = recorded[gateway_fingerprint(credential["access"])]
            assert row["principal"] == "oidc~" + who and row["identity_kind"] == "direct"
            assert row["expires_at"] - row["issued_at"] <= d1.LIFETIME
        return {
            "lakekeeper_cache": "LAKEKEEPER__CACHE__STC__ENABLED=false",
            "issuances": 3,
            "distinct_sessions": 3,
            "sts_calls": sts_calls,
            "ledger_rows": len(rows),
        }

    record("D3_per_issue_sessions", per_issue)

    # --------------------------------------- protected: no direct credentials
    def direct_protected():
        head = ledger_head()
        statuses = {}
        for who, label in (
            ("d1-writer", "PyIceberg"),
            ("d1-reader", "Sail-a"),
            ("d1-peer", "Sail-b"),
        ):
            for suffix in ("", "/credentials"):
                for delegation in ("vended-credentials", "client-managed", "remote-signing", None):
                    headers = {"Authorization": "Bearer " + secret(c.tok(who))}
                    if delegation:
                        headers["X-Iceberg-Access-Delegation"] = delegation
                    response = catalog.http.request(
                        "GET",
                        catalog.base
                        + f"/catalog/v1/{state['warehouse_id']}/namespaces/d1/tables/people"
                        + suffix,
                        headers=headers,
                    )
                    c.deny(response)
                    statuses[f"{label} {suffix or 'load'} {delegation}"] = response.status_code
        # The real client loads metadata, gets no key and cannot read: no fallback.
        real = pyiceberg(
            {
                "token": secret(c.tok("d1-writer")),
                "table": "d1.people",
                "expect_keyless": True,
                "operations": [{"op": "read_keyless_denied"}],
            }
        )
        rows = [row for row in ledger(head) if row["table_uuid"] == people["id"]]
        assert not rows, "protected table credential issued to a direct client"
        everything = [
            row
            for row in ledger()
            if row["table_uuid"] == people["id"] and row["identity_kind"] == "direct"
        ]
        assert not everything, "a direct protected-table issuance exists in the ledger"
        return {
            "rest_statuses": statuses,
            "pyiceberg_real_client": real,
            "direct_protected_ledger_rows": 0,
        }

    record("D07_direct_clients_no_protected_credentials", direct_protected)

    # ---------------------- connector certificate authenticates nowhere else
    def connector_certificate():
        directory = c.directory / "connector"
        directory.mkdir(mode=0o700)

        def openssl(*args):
            run("openssl", *args)

        for name, subject in (("ca", "/CN=D3 Trino connector CA"), ("other-ca", "/CN=D3 other CA")):
            openssl(
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                subject,
                "-keyout",
                directory / (name + "-key.pem"),
                "-out",
                directory / (name + ".pem"),
            )
        (directory / "ext").write_text("extendedKeyUsage=clientAuth\n")
        for name, authority in (("connector", "ca"), ("wrong", "other-ca")):
            openssl(
                "req",
                "-new",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-subj",
                "/CN=trino-catalog",
                "-keyout",
                directory / (name + "-key.pem"),
                "-out",
                directory / (name + ".req"),
            )
            openssl(
                "x509",
                "-req",
                "-in",
                directory / (name + ".req"),
                "-CA",
                directory / (authority + ".pem"),
                "-CAkey",
                directory / (authority + "-key.pem"),
                "-CAcreateserial",
                "-days",
                "1",
                "-extfile",
                directory / "ext",
                "-out",
                directory / (name + ".pem"),
            )
            identity = directory / (name + "-identity.pem")
            identity.write_text(
                (directory / (name + ".pem")).read_text()
                + (directory / (name + "-key.pem")).read_text()
            )
            identity.chmod(0o600)
        connector = str(directory / "connector-identity.pem")
        shared["connector_dir"] = directory
        # Exactly one enforcing binding, as the gateway requires; a separate listener.
        config = dict(
            c.config,
            clients=[
                {
                    "subject": "trino-catalog",
                    "client": "trino-catalog",
                    "team": "trino-catalog",
                    "group": None,
                    "enforcing": True,
                }
            ],
        )
        c.write(directory / "config.json", config)
        (directory / "config.json").chmod(0o444)
        (directory / "ca.pem").chmod(0o444)
        # Private deployment path: a dedicated internal network that only the
        # catalog proxy namespace and (later) Trino join. No client engine joins it.
        run("docker", "network", "create", "--internal", CONNECTOR_NETWORK)
        run(
            "docker",
            "network",
            "connect",
            "--alias",
            CONNECTOR_HOST,
            CONNECTOR_NETWORK,
            catalog.proxy,
        )
        proxy = json.loads(run("docker", "inspect", catalog.proxy))[0]
        address = proxy["NetworkSettings"]["Networks"][CONNECTOR_NETWORK]["IPAddress"]
        assert address, "connector network address"
        shared["connector_address"] = address
        # Listener certificate from the fixture CA with the private name/address,
        # key ownership and mode copied from the D2 gateway's own key.
        listener = directory / "tls"
        listener.mkdir(mode=0o755)
        (directory / "server.ext").write_text(
            "subjectAltName=DNS:"
            + CONNECTOR_HOST
            + ",IP:"
            + address
            + "\nextendedKeyUsage=serverAuth\n"
        )
        openssl(
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=" + CONNECTOR_HOST,
            "-keyout",
            listener / "server.key",
            "-out",
            directory / "server.req",
        )
        openssl(
            "x509",
            "-req",
            "-in",
            directory / "server.req",
            "-CA",
            catalog.provider.ca,
            "-CAkey",
            c.work / "ca/key.pem",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            directory / "server.ext",
            "-out",
            listener / "server.crt",
        )
        owner, mode = run("sudo", "stat", "-c", "%u:%g %a", c.tls / "server.key").split()
        run("sudo", "chown", owner, listener / "server.key")
        run("sudo", "chmod", mode, listener / "server.key")
        container(
            "catalog-gateway-connector",
            "localhost/authz-serve:s1",
            ["catalog-gateway"],
            env=dict(
                c.gateway_env,
                AUTHZ_LISTEN=address + ":8445",
                CATALOG_TRINO_CLIENT_CA_FILE="/connector-ca.pem",
            ),
            mounts=[m for m in c.mounts if m[1] not in ("/config.json", "/tls")]
            + [
                (listener, "/tls"),
                (directory / "config.json", "/config.json"),
                (directory / "ca.pem", "/connector-ca.pem"),
            ],
            network="container:" + catalog.proxy,
            extra=["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true"],
        )
        ca = str(catalog.provider.ca)
        tokens = {who: secret(c.tok(who)) for who in ("trino-catalog", "d1-reader")}
        warehouse = state["warehouse_id"]
        config_path = "/catalog/v1/config?warehouse=" + d1.WAREHOUSE
        people_path = f"/catalog/v1/{warehouse}/namespaces/d1/tables/people"
        enforcing = "https://" + address + ":8445"
        control = {
            "label": "enforcing_connector_config",
            "url": enforcing + config_path,
            "ca": ca,
            "identity": connector,
            "bearer": tokens["trino-catalog"],
        }
        common.wait(lambda: probes([control], private=True)[control["label"]].get("status") == 200)
        _, body = c.issue("a")
        object_url = (
            storage.endpoint + "/" + d1.BUCKET + "/" + d1.object_key(body["metadata-location"])
        )
        discovery = catalog.provider.discovery
        public = [
            {
                "label": "s3_unsigned_with_connector_cert",
                "url": object_url,
                "ca": str(storage.ca),
                "identity": connector,
            },
            {"label": "s3_unsigned_without_cert", "url": object_url, "ca": str(storage.ca)},
            {
                "label": "s3_listing_with_connector_cert",
                "url": storage.endpoint + "/",
                "ca": str(storage.ca),
                "identity": connector,
            },
            {
                "label": "rauthy_client_credentials_with_connector_cert",
                "url": discovery["token_endpoint"],
                "method": "POST",
                "ca": ca,
                "identity": connector,
                "form": {"grant_type": "client_credentials", "client_id": "trino-catalog"},
            },
            {
                "label": "authz_opa_with_connector_cert",
                "url": "https://cedar:8443/opa/allow",
                "method": "POST",
                "ca": ca,
                "identity": connector,
                # Well-formed Trino OPA input without the service key.
                "json": {
                    "input": {
                        "context": {"identity": {"user": "oidc~trino-catalog"}},
                        "action": {"operation": "ExecuteQuery"},
                    }
                },
            },
            {
                "label": "authz_decide_with_connector_cert",
                "url": "https://cedar:8443/decide",
                "method": "POST",
                "ca": ca,
                "identity": connector,
                "json": [],
            },
            {
                "label": "authz_snapshot_with_connector_cert",
                "url": "https://cedar:8443/snapshot",
                "method": "POST",
                "ca": ca,
                "identity": connector,
                "json": {},
            },
            {
                "label": "catalog_public_with_connector_cert_no_token",
                "url": catalog.base + config_path,
                "ca": ca,
                "identity": connector,
            },
            {
                "label": "catalog_public_protected_with_connector_cert_and_token",
                "url": catalog.base + people_path,
                "ca": ca,
                "identity": connector,
                "bearer": tokens["trino-catalog"],
            },
        ]
        if discovery.get("userinfo_endpoint"):
            public.append(
                {
                    "label": "rauthy_userinfo_with_connector_cert",
                    "url": discovery["userinfo_endpoint"],
                    "ca": ca,
                    "identity": connector,
                }
            )
        private = [
            control,
            {
                "label": "lakekeeper_direct_with_connector_cert_and_token",
                "url": "https://localhost:8182" + config_path,
                "ca": ca,
                "identity": connector,
                "bearer": tokens["trino-catalog"],
            },
            {
                "label": "enforcing_without_cert",
                "url": enforcing + config_path,
                "ca": ca,
                "bearer": tokens["trino-catalog"],
            },
            {
                "label": "enforcing_wrong_ca_cert",
                "url": enforcing + config_path,
                "ca": ca,
                "identity": str(directory / "wrong-identity.pem"),
                "bearer": tokens["trino-catalog"],
            },
            {
                "label": "enforcing_connector_cert_no_token",
                "url": enforcing + config_path,
                "ca": ca,
                "identity": connector,
            },
            {
                "label": "enforcing_connector_cert_reader_token",
                "url": enforcing + people_path,
                "ca": ca,
                "identity": connector,
                "bearer": tokens["d1-reader"],
            },
            {
                "label": "enforcing_connector_cert_and_token_protected",
                "url": enforcing + people_path,
                "ca": ca,
                "identity": connector,
                "bearer": tokens["trino-catalog"],
            },
        ]
        head = ledger_head()
        observed = probes(public) | probes(private, private=True)
        for label in (
            "s3_unsigned_with_connector_cert",
            "s3_unsigned_without_cert",
            "rauthy_client_credentials_with_connector_cert",
            "rauthy_userinfo_with_connector_cert",
            "authz_opa_with_connector_cert",
            "authz_decide_with_connector_cert",
            "authz_snapshot_with_connector_cert",
            "catalog_public_with_connector_cert_no_token",
            "lakekeeper_direct_with_connector_cert_and_token",
            "enforcing_connector_cert_no_token",
            "enforcing_connector_cert_reader_token",
        ):
            if label in observed:
                assert refused(observed[label]), (label, observed[label])
        for label in (
            "authz_opa_with_connector_cert",
            "authz_decide_with_connector_cert",
            "authz_snapshot_with_connector_cert",
        ):
            assert observed[label]["status"] == 401, (label, observed[label])
        # Both unsigned S3 requests are refused: the certificate maps to no S3 identity.
        listing = observed["s3_listing_with_connector_cert"]
        assert listing["outcome"] != "unreachable" and not listing.get("bucket_names"), listing
        assert (
            observed["lakekeeper_direct_with_connector_cert_and_token"]["outcome"] == "tls_refused"
        )
        for label in ("enforcing_without_cert", "enforcing_wrong_ca_cert"):
            assert observed[label]["outcome"] == "tls_refused", (label, observed[label])
        ordinary = observed["catalog_public_protected_with_connector_cert_and_token"]
        assert ordinary["outcome"] == "http" and not ordinary["credential"], ordinary
        assert observed["enforcing_connector_config"]["status"] == 200
        # Gateway-level positive control only; NOT Trino D07 acceptance.
        exception = observed["enforcing_connector_cert_and_token_protected"]
        assert exception["status"] == 200 and exception["credential"], exception
        rows = [row for row in ledger(head) if row["table_uuid"] == people["id"]]
        assert rows and all(
            row["identity_kind"] == "enforcing" and row["principal"] == "oidc~trino-catalog"
            for row in rows
        ), rows
        return {
            "probes": observed,
            "only_accepting_listener": "catalog-gateway-connector 127.0.0.1:8445 (private)",
            "protected_ledger_rows": [
                {k: row[k] for k in ("principal", "identity_kind", "scope", "route")}
                for row in rows
            ],
            "engine_use": "not exercised: Trino keystore pin pending",
        }

    record("D07_connector_certificate_isolation", connector_certificate)

    # ------------------------------------------------ Trino, unprotected table
    def trino_unprotected():
        import auth_trino

        old_write, old_container = auth_trino.write, auth_trino.container

        def trino_write(path, data):
            if str(path).endswith("catalog/iceberg.properties"):
                data = d1.iceberg_properties(data)
            return old_write(path, data)

        def trino_container(name, image, *args, **kwargs):
            env = dict(kwargs.get("env") or {})
            kwargs["env"] = {k: v for k, v in env.items() if not k.startswith(("S3_", "AWS_"))}
            return old_container(name, image, *args, **kwargs)

        human = secret(catalog.provider.human()["access_token"])
        with (
            patch.object(auth_trino, "write", trino_write),
            patch.object(auth_trino, "container", trino_container),
        ):
            sql, trino_tls = auth_trino.start(
                catalog, run("sudo", "cat", c.work / "trino-key").strip(), {state["alice"]: human}
            )
        shared["sql"] = sql
        env = json.loads(run("docker", "inspect", "trino"))[0]["Config"]["Env"]
        names = sorted(item.split("=", 1)[0] for item in env)
        assert not [n for n in names if n.startswith(("AWS_", "S3_"))], names
        properties = run("sudo", "cat", c.work / "trino-s2-batch/catalog/iceberg.properties")
        assert "vended-credentials-enabled=true" in properties
        assert "aws-access-key" not in properties and "aws-secret-key" not in properties
        head = ledger_head()
        rows = sql(state["alice"], "SELECT id FROM iceberg.d1.a ORDER BY id")
        assert rows == {"rows": [[1], [2]]}, rows
        issued = ledger(head)
        assert any(
            row["table_uuid"] == state["ids"]["a"]
            and row["principal"] == "oidc~trino-catalog"
            and row["identity_kind"] == "direct"
            for row in issued
        ), issued
        head = ledger_head()
        blocked = sql(state["alice"], "SELECT id, region, email FROM iceberg.d1.people ORDER BY id")
        assert "error" in blocked and "rows" not in blocked, blocked
        assert not [row for row in ledger(head) if row["table_uuid"] == people["id"]]
        return {
            "env_names": names,
            "unprotected_rows": rows,
            "unprotected_ledger": "direct issuance to oidc~trino-catalog",
            "protected_via_ordinary_listener": {
                "errorName": blocked["error"].get("errorName"),
                "message": str(blocked["error"].get("message", ""))[:300],
                "credentials_issued": 0,
            },
            "trino_tls": trino_tls,
        }

    record("D07_trino_unprotected_vending", trino_unprotected)

    if BEFORE_SAIL is not None:
        BEFORE_SAIL(common, c)

    # ------------------------------------------------- Sail 0.7.3, no static key
    def sail_diagnosis(who, audit_head, since):
        """Where a Sail table-load refusal comes from; observes, never changes state."""
        principal = "oidc~" + who
        audit = sql_json(
            "SELECT COALESCE(json_agg(row_to_json(a) ORDER BY a.id),'[]'::json) FROM ("
            "SELECT id, principal, decision, reason, result FROM authz_audit WHERE id > "
            + str(int(audit_head))
            + " AND principal IN ('"
            + principal
            + ("','unauthenticated" if DIAGNOSTICS else "")
            + "') ORDER BY id LIMIT 60) a"
        )

        def log_lines(container, needles, limit=20):
            completed = subprocess.run(
                ["docker", "logs", "--since", since, container],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            lines = (completed.stdout + completed.stderr).splitlines()
            return [line[:300] for line in lines if any(n in line for n in needles)][-limit:]

        grants = [
            grant
            for grant in snapshot()["grants"]
            if grant["subject"] == {"kind": "User", "id": principal}
        ]
        return {
            "authz_audit": audit,
            **(
                {
                    "sail_debug": log_lines(
                        "sail-" + ("a" if who == "d1-reader" else "b"),
                        ("sail_catalog_iceberg", "403", "Forbidden"),
                        limit=60,
                    ),
                    "s3_request_status": DIAG_EXTRA(since) if DIAG_EXTRA else [],
                }
                if DIAGNOSTICS
                else {}
            ),
            "gateway_refusals": log_lines("catalog-gateway", ("refused",)),
            # Access lines carry method, path and status only; no headers or bodies.
            "catalog_proxy": log_lines(catalog.proxy, (" 4", " 5")),
            "lakekeeper": log_lines(
                catalog.backend, ("403", "Forbidden", "denied", "Unauthorized", "ERROR", "WARN")
            ),
            "cedar_grants_for_identity": grants,
            "table_ids": {name: state["ids"][name] for name in ("a", "people")},
        }

    def diagnose(*args):
        # Capture problems are recorded; they never change the Sail outcome.
        try:
            return sail_diagnosis(*args)
        except Exception as exc:  # noqa: BLE001 - diagnostic only
            return {"capture_error": (type(exc).__name__ + ": " + str(exc))[:300]}

    def sail():
        import auth_sail

        original_container = auth_sail.container

        def sail_container(name, image, *args, **kwargs):
            if name.startswith("sail-"):
                env = dict(kwargs.get("env") or {})
                # Endpoint/region stay so the observation is about credentials.
                for variable in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
                    env.pop(variable, None)
                listing = env["SAIL_CATALOG__LIST"]
                assert listing.count('warehouse="bakeoff"') == 1, listing
                env["SAIL_CATALOG__LIST"] = listing.replace(
                    'warehouse="bakeoff"', 'warehouse="' + d1.WAREHOUSE + '"'
                )
                kwargs["env"] = env
            return original_container(name, image, *args, **kwargs)

        with patch.object(auth_sail, "container", sail_container):
            auth_sail.launch(catalog, TEAM_TOKENS(c))
        evidence = {"verdict": "BLOCKED", "teams": {}}
        provider = catalog.provider
        # Real users through the per-team Sail gateway, as in T13: alice is in
        # lake-readers (team a), bob in no-access (team b).
        users = {
            "a": secret(provider.human()["access_token"]),
            "b": secret(
                provider.human(email="bob@idp.test", password=provider.bob_password)["access_token"]
            ),
        }
        for team, who in (("a", "d1-reader"), ("b", "d1-peer")):
            env = json.loads(run("docker", "inspect", "sail-" + team))[0]["Config"]["Env"]
            names = sorted(item.split("=", 1)[0] for item in env)
            assert not [
                n
                for n in names
                if n.startswith("S3_") or any(s in n for s in ("KEY", "SECRET", "TOKEN"))
            ], names
            queries = {}
            head = ledger_head()
            # Diagnosis only (owner 2026-12-02): read-only, sanitized capture.
            audit_head = int(sql_json("SELECT COALESCE(max(id),0) FROM authz_audit"))
            since = str(int(time.time()) - 1)
            for label, query in (
                ("transport_control", "SELECT 1 AS one"),
                ("unprotected_read", "SELECT id FROM bakeoff.d1.a ORDER BY id"),
                ("protected_read", "SELECT id FROM bakeoff.d1.people ORDER BY id"),
            ):
                result = json.loads(
                    run(
                        ROOT / ".sources/sail-venv/bin/python",
                        ROOT / "integration/auth_sail_query.py",
                        input=json.dumps({"token": users[team], "sql": query}),
                        env=dict(os.environ, GRPC_DEFAULT_SSL_ROOTS_FILE_PATH=str(provider.ca)),
                    )
                )
                if label == "transport_control":
                    # Without a working path, no read failure says anything about Sail.
                    assert result["status"] == "OK" and result["rows"] == [{"one": 1}], result
                else:
                    assert result["status"] != "OK", (
                        "Sail read without a static key; needs full D3 qualification, not counted",
                        label,
                        result.get("rows"),
                    )
                queries[label] = {
                    "status": result["status"],
                    "seconds": round(result["seconds"], 2),
                    "detail": str(result.get("detail", ""))[:600],
                    "rows": len(result.get("rows") or []),
                }
            issued = [row for row in ledger(head) if row["principal"] == "oidc~" + who]
            assert not [row for row in issued if row["table_uuid"] == people["id"]]
            evidence["teams"][team] = {
                "catalog_identity": who,
                "env_names": names,
                "queries": queries,
                "credentials_issued_to_team_during_queries": len(issued),
                "issued_tables": sorted({row["table_uuid"] for row in issued}),
                "diagnosis": diagnose(who, audit_head, since),
            }
        if AFTER_SAIL is not None:
            AFTER_SAIL(common, c, users, evidence)
        return evidence

    record(SAIL_CASE, sail)
    if c.results["cases"][SAIL_CASE]["status"] == "pass":
        # Observed as expected: Sail 0.7.3 cannot use vended credentials. Never a PASS.
        c.results["cases"][SAIL_CASE]["status"] = "blocked"
        c.results["cases"][SAIL_CASE]["reason"] = (
            "Expected BLOCKED: Sail 0.7.3 does not use vended credentials; no static key given."
        )
        c.save()

    # ---------------------------------------------------------- measurements
    def measurements():
        measured = []
        for concurrency in (1, 8, 32):
            attempts = max(8, concurrency * 2)
            calls = meter.calls
            burst = pyiceberg(
                {
                    "mode": "burst",
                    "token": secret(c.tok("d1-writer")),
                    "table": "d1.a",
                    "concurrency": concurrency,
                    "attempts": attempts,
                    "operations": [],
                }
            )["burst"]
            sts = meter.calls - calls
            assert burst["success"] > 0, burst
            assert burst["distinct_sessions"] == burst["success"], "shared session under load"
            measured.append(
                {
                    "engine": "PyIceberg",
                    "operation": "load_table",
                    "concurrency": concurrency,
                    "attempts": burst["attempts"],
                    "success": burst["success"],
                    "failures": burst["failures"],
                    "distinct_sessions": burst["distinct_sessions"],
                    "loads_per_s": burst["attempts"] / burst["duration_s"],
                    **percentiles(burst["latencies_s"]),
                    "sts_calls": sts,
                    "sts_calls_per_load": sts / burst["attempts"],
                    "sts_calls_per_s": sts / burst["duration_s"],
                }
            )
            c.results["measurements"] = measured
            c.save()
        sql = shared.get("sql")
        assert sql, "Trino did not start; its measurements are missing"
        for concurrency in (1, 8, 32):
            attempts = max(8, concurrency * 2)
            calls = meter.calls

            def query(_):
                return measurement_outcome(
                    sql, state["alice"], "SELECT count(*) FROM iceberg.d1.a", common.clean
                )

            started = time.monotonic()
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                outcomes = list(pool.map(query, range(attempts)))
            duration = time.monotonic() - started
            sts = meter.calls - calls
            retain_measurement_errors(c, "Trino", concurrency, outcomes, common.clean)
            success = sum(ok for _, ok, _ in outcomes)
            assert success > 0, outcomes
            measured.append(
                {
                    "engine": "Trino",
                    "operation": "SELECT count(*) (table load + scan)",
                    "concurrency": concurrency,
                    "attempts": attempts,
                    "success": success,
                    "queries_per_s": attempts / duration,
                    **percentiles([elapsed for elapsed, _, _ in outcomes]),
                    "sts_calls": sts,
                    "sts_calls_per_query": sts / attempts,
                    "sts_calls_per_s": sts / duration,
                }
            )
            c.results["measurements"] = measured
            c.save()
        return measured

    record("D3_measurements", measurements)
    if AFTER_TRINO_MEASUREMENTS is not None:
        AFTER_TRINO_MEASUREMENTS(common, c)

    # ------------------ Trino protected path through the enforcing listener
    def trino_enforcing():
        import auth_trino

        assert "connector_dir" in shared, "connector listener was not qualified"
        directory = shared["connector_dir"]
        keystore = directory / "keystore"
        keystore.mkdir(mode=0o700)
        password = secret()
        (keystore / "password").write_text(password)  # no trailing newline
        run(
            "openssl",
            "pkcs12",
            "-export",
            "-name",
            "trino-catalog",
            "-inkey",
            directory / "connector-key.pem",
            "-in",
            directory / "connector.pem",
            "-passout",
            "file:" + str(keystore / "password"),
            "-out",
            keystore / "client.p12",
        )
        run("docker", "rm", "-fv", "trino")
        run("sudo", "rm", "-rf", c.work / "trino-s2-batch")
        old_write, old_container = auth_trino.write, auth_trino.container
        public_uri = "iceberg.rest-catalog.uri=" + catalog.base + "/catalog"
        private_uri = "iceberg.rest-catalog.uri=https://" + CONNECTOR_HOST + ":8445/catalog"

        def trino_write(path, data):
            if str(path).endswith("catalog/iceberg.properties"):
                data = d1.iceberg_properties(data)
                assert data.count(public_uri + "\n") == 1, "catalog URI"
                data = data.replace(public_uri + "\n", private_uri + "\n")
            result = old_write(path, data)
            if str(path).endswith("user-mapping.json"):
                # Owned by UID 10001, 0400, like every other file auth_trino mounts.
                shutil.copy(keystore / "client.p12", path.parent / "client.p12")
                shutil.copy(keystore / "password", path.parent / "client-password")
                (path.parent / "client-keystore.properties").write_text(
                    "path=/etc/trino/client.p12\ntype=PKCS12\n"
                    "password-file=/etc/trino/client-password\n"
                )
            return result

        def trino_container(name, image, *args, **kwargs):
            env = dict(kwargs.get("env") or {})
            kwargs["env"] = {k: v for k, v in env.items() if not k.startswith(("S3_", "AWS_"))}
            value = old_container(name, image, *args, **kwargs)
            if name == "trino":
                run("docker", "network", "connect", CONNECTOR_NETWORK, name)
            else:
                assert name == "trino-proxy"
            return value

        human = secret(catalog.provider.human()["access_token"])
        with (
            patch.object(auth_trino, "write", trino_write),
            patch.object(auth_trino, "container", trino_container),
        ):
            sql, trino_tls = auth_trino.start(
                catalog, run("sudo", "cat", c.work / "trino-key").strip(), {state["alice"]: human}
            )
        shared["enforcing_sql"] = sql
        shared["human"] = human
        shared["secrets"] = [
            password,
            catalog.provider.client_secrets["trino-catalog"],
            storage.access,
            storage.password,
        ]
        env = json.loads(run("docker", "inspect", "trino"))[0]["Config"]["Env"]
        names = sorted(item.split("=", 1)[0] for item in env)
        assert not [n for n in names if n.startswith(("AWS_", "S3_"))], names
        properties = run("sudo", "cat", c.work / "trino-s2-batch/catalog/iceberg.properties")
        assert private_uri in properties and "aws-access-key" not in properties
        # Client engines cannot reach the private listener at all.
        reach = {}
        for target in ("sail-a", "sail-b"):
            pid = str(json.loads(run("docker", "inspect", target))[0]["State"]["Pid"])
            run(
                "sudo",
                "nsenter",
                "-t",
                pid,
                "-n",
                ROOT / ".venv/bin/python",
                "-c",
                "import socket,sys\ntry: socket.create_connection((sys.argv[1],8445),timeout=3)\n"
                "except OSError: pass\nelse: raise AssertionError('connector listener reachable')\n",
                shared["connector_address"],
            )
            reach[target] = "no route to the connector listener"
        head = ledger_head()
        rows = sql(state["alice"], "SELECT id, region, email FROM iceberg.d1.people ORDER BY id")
        issued = [row for row in ledger(head) if row["table_uuid"] == people["id"]]
        shared["protected_rows"] = rows
        shared["protected_ledger"] = issued
        assert issued, "no protected credential issued to the connector"
        assert all(
            row["identity_kind"] == "enforcing"
            and row["principal"] == "oidc~trino-catalog"
            and row["scope"] == "read"
            for row in issued
        ), issued
        return {
            "trino_ubi": json.loads((ROOT / "images.lock.json").read_text())["trino-ubi"],
            "catalog_uri": private_uri.split("=", 1)[1],
            "client_keystore": "PKCS12 from the dedicated connector CA; trusted only by the connector listener",
            "env_names": names,
            "client_engine_reachability": reach,
            "protected_ledger": [
                {k: row[k] for k in ("principal", "identity_kind", "scope", "route")}
                for row in issued
            ],
            "trino_tls": trino_tls,
        }

    record("D07_trino_protected_credentials", trino_enforcing)

    def leaks(text):
        """Secret material or credential fields in Trino output, errors or logs."""
        found = [marker for marker in d1.TEMPORARY if marker in text]
        found += ["jwt-shaped" for _ in [1] if "eyJ" in text]
        found += ["known-secret" for value in shared.get("secrets", []) if value and value in text]
        return found

    def rows_masks():
        sql = shared["enforcing_sql"]
        rows = shared["protected_rows"]
        assert rows == {"rows": [[1, "eu", None], [3, "eu", None]]}, rows
        count = sql(state["alice"], "SELECT count(*) FROM iceberg.d1.people")
        assert count == {"rows": [[2]]}, count
        hidden = sql(state["alice"], "SELECT email FROM iceberg.d1.people WHERE id = 2")
        assert hidden == {"rows": []}, hidden
        unmasked = sql(
            state["alice"], "SELECT count(*) FROM iceberg.d1.people WHERE email IS NOT NULL"
        )
        assert unmasked == {"rows": [[0]]}, unmasked
        return {
            "exact_rows_and_null_masks": rows,
            "filtered_count": count,
            "filtered_row_hidden": hidden,
            "no_unmasked_email": unmasked,
        }

    record(
        "D07_trino_row_filters_and_masks", rows_masks, requires=("D07_trino_protected_credentials",)
    )

    def failed(result):
        assert "error" in result and not result.get("rows"), result
        error = result["error"]
        text = json.dumps(error)
        assert not leaks(text), leaks(text)
        return {"errorName": error.get("errorName"), "message": str(error.get("message", ""))[:300]}

    def impersonation():
        from common import HTTPS

        sql = shared["enforcing_sql"]
        http = HTTPS(catalog.provider.ca)
        evidence = {}

        def statement(query, headers):
            """Follow every page; returns (first HTTP status, data rows, final error)."""
            response = http.request(
                "POST", "https://trino:8443/v1/statement", data=query, headers=headers
            )
            if response.status_code != 200:
                return response.status_code, [], "http"
            page, data = response.json(), []
            while True:
                data.extend(page.get("data", []))
                if "error" in page or "nextUri" not in page:
                    return 200, data, page.get("error", {}).get("errorName")
                page = http.json("GET", page["nextUri"], headers=headers)

        # A user's JWT cannot claim the connector's identity.
        status, data, error = statement(
            "SELECT id FROM iceberg.d1.people",
            {"X-Trino-User": "oidc~trino-catalog", "Authorization": "Bearer " + shared["human"]},
        )
        assert not data and (status in (401, 403) or error), (status, error)
        evidence["x_trino_user_connector"] = {"status": status, "error": error}
        # The connector's own client-credentials token is not a Trino login.
        status, data, error = statement(
            "SELECT 1", {"Authorization": "Bearer " + secret(c.tok("trino-catalog"))}
        )
        assert status in (401, 403) and not data, (status, error)
        evidence["connector_token_as_login"] = status
        evidence["set_session_authorization"] = failed(
            sql(state["alice"], "SET SESSION AUTHORIZATION 'oidc~trino-catalog'")
        )
        # A user token presented with the connector certificate is refused at the
        # gateway (D07_connector_certificate_isolation: enforcing_connector_cert_reader_token).
        return evidence

    record("D07_trino_impersonation", impersonation, requires=("D07_trino_protected_credentials",))

    def arbitrary_path():
        sql = shared["enforcing_sql"]
        head = ledger_head()
        location = "s3://" + d1.BUCKET + "/" + state["keys"]["b"]
        attempts = {
            "register_other_location": "CALL iceberg.system.register_table("
            "schema_name => 'd1', table_name => 'evil', table_location => '" + location + "')",
            "create_at_other_location": "CREATE TABLE iceberg.d1.evil2 (id bigint) "
            "WITH (location = '" + location + "')",
            "ctas_at_other_location": "CREATE TABLE iceberg.d1.evil3 WITH (location = '"
            + location
            + "') AS SELECT 1 AS id",
            "other_table_files": 'SELECT file_path FROM iceberg.d1."b$files"',
            "other_table_rows": "SELECT * FROM iceberg.d1.b",
            "remove_orphan_files": "ALTER TABLE iceberg.d1.people EXECUTE remove_orphan_files",
            "drop_protected": "DROP TABLE iceberg.d1.people",
        }
        evidence = {name: failed(sql(state["alice"], query)) for name, query in attempts.items()}
        catalogs = sql(state["alice"], "SHOW CATALOGS")
        names = sorted(row[0] for row in catalogs.get("rows", []))
        assert set(names) <= {"iceberg", "system", "tpch"}, names
        evidence["catalogs"] = names
        for table in ("evil", "evil2", "evil3"):
            response = c.request(table, "d1-writer")
            assert response.status_code == 404, (table, response.status_code)
        issued = ledger(head)
        assert all(row["table_uuid"] == people["id"] for row in issued), issued
        evidence["ledger_tables"] = sorted({row["table_uuid"] for row in issued})
        return evidence

    record(
        "D07_trino_arbitrary_path", arbitrary_path, requires=("D07_trino_protected_credentials",)
    )

    def extraction():
        sql = shared["enforcing_sql"]
        outputs = {}
        for name, query in {
            "show_create": "SHOW CREATE TABLE iceberg.d1.people",
            "properties": 'SELECT * FROM iceberg.d1."people$properties"',
            "files": 'SELECT file_path FROM iceberg.d1."people$files"',
            "session": "SHOW SESSION",
            "catalog_properties": "SELECT * FROM system.metadata.catalogs",
            "queries": "SELECT query FROM system.runtime.queries",
            "explain_analyze": "EXPLAIN ANALYZE SELECT * FROM iceberg.d1.people",
            "error_message": "SELECT no_such_column FROM iceberg.d1.people",
        }.items():
            result = sql(state["alice"], query)
            text = json.dumps(result)
            assert not leaks(text), (name, leaks(text))
            outputs[name] = "error" if "error" in result else len(result.get("rows", []))
        logs = subprocess.run(
            ["docker", "logs", "trino"], capture_output=True, text=True, check=True, timeout=60
        )
        found = leaks(logs.stdout + logs.stderr)
        assert not found, ("trino logs", found)
        return {
            "outputs": outputs,
            "logs": "no credential fields, JWT-shaped values or known secrets",
            "markers": [
                *d1.TEMPORARY,
                "eyJ",
                "connector keystore password",
                "connector client secret",
                "fixture static key",
            ],
        }

    record(
        "D07_trino_credential_extraction", extraction, requires=("D07_trino_protected_credentials",)
    )

    def trino_enforcing_measurements():
        sql = shared["enforcing_sql"]
        measured = []
        for concurrency in (1, 8, 32):
            attempts = max(8, concurrency * 2)
            calls, head = meter.calls, ledger_head()

            def query(_):
                return measurement_outcome(
                    sql, state["alice"], "SELECT count(*) FROM iceberg.d1.people", common.clean
                )

            started = time.monotonic()
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                outcomes = list(pool.map(query, range(attempts)))
            duration = time.monotonic() - started
            sts = meter.calls - calls
            retain_measurement_errors(c, "Trino", concurrency, outcomes, common.clean)
            success = sum(ok for _, ok, _ in outcomes)
            assert success > 0, outcomes
            measured.append(
                {
                    "engine": "Trino (enforcing listener, protected table)",
                    "concurrency": concurrency,
                    "attempts": attempts,
                    "success": success,
                    "queries_per_s": attempts / duration,
                    **percentiles([elapsed for elapsed, _, _ in outcomes]),
                    "sts_calls": sts,
                    "sts_calls_per_query": sts / attempts,
                    "sts_calls_per_s": sts / duration,
                    "enforcing_issuances": len(ledger(head)),
                }
            )
        c.results["measurements_enforcing"] = measured
        c.save()
        return measured

    record(
        "D3_measurements_trino_enforcing",
        trino_enforcing_measurements,
        requires=("D07_trino_protected_credentials",),
    )

    # ---------------------- one shared 900 s window: PyIceberg and two teams
    window = {}

    def mutate_grant(subject, table, remove):
        c.mutate(
            {
                "op": "grant",
                "grant": {
                    "subject": {"kind": "User", "id": subject},
                    "resource": {"kind": "Table", "id": state["ids"][table]},
                    "access": "select",
                },
                "remove": remove,
            }
        )

    def teams(token_file):
        # Team A (d1-reader) owns e; team B (d1-peer) owns f; neither can see the other.
        mutate_grant("oidc~d1-reader", "f", True)
        mutate_grant("oidc~d1-peer", "f", False)
        grants = snapshot()["grants"]
        assert {
            "subject": {"kind": "User", "id": "oidc~d1-peer"},
            "resource": {"kind": "Table", "id": state["ids"]["f"]},
            "access": "select",
        } in grants
        a1, body_e = c.issue("e", "d1-reader")
        b1, body_f = c.issue("f", "d1-peer")
        key_e = d1.object_key(body_e["metadata-location"])
        key_f = d1.object_key(body_f["metadata-location"])

        def isolated(a, b, stage):
            assert s3_for(a).get_object(Bucket=d1.BUCKET, Key=key_e)["Body"].read()
            assert s3_for(b).get_object(Bucket=d1.BUCKET, Key=key_f)["Body"].read()
            result = {
                "a_reads_b": storage_denied(
                    lambda: s3_for(a).get_object(Bucket=d1.BUCKET, Key=key_f)
                ),
                "b_reads_a": storage_denied(
                    lambda: s3_for(b).get_object(Bucket=d1.BUCKET, Key=key_e)
                ),
                "a_lists_b": storage_denied(
                    lambda: s3_for(a).list_objects_v2(
                        Bucket=d1.BUCKET, Prefix=state["keys"]["f"] + "/"
                    )
                ),
            }
            for table, who in (("f", "d1-reader"), ("e", "d1-peer")):
                for suffix in ("", "/credentials"):
                    c.deny(c.request(table, who, suffix))
            result["catalog_cross_team"] = "no credential on load or refresh"
            return {"stage": stage, **result}

        stages = [isolated(a1, b1, "issued")]
        refresh_at = min(a1["expires_at_ms"], b1["expires_at_ms"]) / 1000 - 300
        time.sleep(max(0.0, refresh_at - time.time()))
        a2, _ = c.issue("e", "d1-reader", "/credentials")
        b2, _ = c.issue("f", "d1-peer", "/credentials")
        assert (
            len({a1["fingerprint"], a2["fingerprint"], b1["fingerprint"], b2["fingerprint"]}) == 4
        )
        stages.append(isolated(a2, b2, "refreshed_before_expiry"))
        # PyIceberg's explicit reload after expiry uses its own fresh catalog token.
        c.write(token_file, secret(c.tok("d1-writer")))
        expired_at = max(a1["expires_at_ms"], b1["expires_at_ms"]) / 1000 + 15
        time.sleep(max(0.0, expired_at - time.time()))
        old = {
            "a1_own": storage_denied(
                lambda: s3_for(a1).get_object(Bucket=d1.BUCKET, Key=key_e), EXPIRED_CODES
            ),
            "b1_own": storage_denied(
                lambda: s3_for(b1).get_object(Bucket=d1.BUCKET, Key=key_f), EXPIRED_CODES
            ),
        }
        stages.append({**isolated(a2, b2, "after_first_expiry"), "expired_sessions": old})
        rows = ledger()
        for row in rows:
            if row["table_uuid"] == state["ids"]["e"]:
                assert row["principal"] != "oidc~d1-peer", row
            if row["table_uuid"] == state["ids"]["f"] and row["id"] > window["head"]:
                assert row["principal"] != "oidc~d1-reader", row
        return {
            "team_a": "oidc~d1-reader (table e)",
            "team_b": "oidc~d1-peer (table f)",
            "stages": stages,
            "first_sessions_expire_at": [a1["expires_at_ms"], b1["expires_at_ms"]],
            "refresh_at": refresh_at,
        }

    def expiry_window():
        window["head"] = ledger_head()
        scratch = Path(tempfile.mkdtemp(prefix="d3-pyiceberg-"))
        token_file = scratch / "fresh-token"
        request = {
            "uri": catalog.base + "/catalog",
            "warehouse": d1.WAREHOUSE,
            "forbidden_fingerprints": state["static"],
            "token": secret(c.tok("d1-writer")),
            "table": "d1.a",
            "operations": [
                {"op": "read_retained"},
                {"op": "wait_until_expired", "after_s": 15},
                {"op": "read_retained_expired"},
                {"op": "reload_read", "token_file": str(token_file), "wait_s": 300},
            ],
        }
        home = scratch / "home"
        home.mkdir()
        with open(scratch / "out", "w") as out, open(scratch / "err", "w") as err:
            process = subprocess.Popen(
                [sys.executable, "-I", str(ROOT / "integration/phase_d1_client.py")],
                stdin=subprocess.PIPE,
                stdout=out,
                stderr=err,
                text=True,
                env=d1.scrubbed_env(catalog.provider.ca, home),
            )
            process.stdin.write(json.dumps(request))
            process.stdin.close()
            try:
                window["teams"] = teams(token_file)
            except Exception as exc:  # noqa: BLE001 - reported as its own case
                window["teams_error"] = str(exc)[:2000] + "\n" + traceback.format_exc()
            returncode = process.wait(timeout=1500)
        try:
            if returncode:
                raise RuntimeError(common.clean((scratch / "err").read_text()[-4000:]))
            evidence = json.loads((scratch / "out").read_text())
        finally:
            shutil.rmtree(scratch)
        assert evidence["retained_reads"] == [[{"id": 1}, {"id": 2}]], evidence
        assert evidence["waited_past_expiry_s"] >= 15
        reloaded = evidence["reloaded"]
        assert reloaded["rows"] == [{"id": 1}, {"id": 2}], reloaded
        return evidence

    record("D08_pyiceberg_expiry", expiry_window)

    def two_teams():
        if "teams_error" in window:
            raise AssertionError(window["teams_error"])
        assert "teams" in window, "the shared expiry window did not run"
        return window["teams"]

    record("D08_two_teams_expiry", two_teams)
    if AFTER_ENGINE_EXPIRY is not None:
        AFTER_ENGINE_EXPIRY(common, c)
    results = c.results
    results["summary"] = {case: results["cases"][case]["status"] for case in CASES} | {
        name: "blocked" for name in BLOCKED
    }
    c.save()
    assert results["cases"][SAIL_CASE]["status"] == "blocked", "Sail observation incomplete"
    assert all(results["cases"][case]["status"] == "pass" for case in CASES if case != SAIL_CASE), (
        "Phase D3 incomplete; see sanitized evidence"
    )


def main():
    evidence = json.loads((ROOT / "reports/phase-d3-pins.json").read_text())
    auth_fixture.PINS.update(evidence["effective"])
    d1.CASES = CASES
    d1.BLOCKED = BLOCKED
    original_profile = d1.storage_profile

    def profile(*args, **kwargs):
        value = original_profile(*args, **kwargs)
        assert d2.METER.endpoint
        value["sts-endpoint"] = d2.METER.endpoint
        return value

    d1.storage_profile = profile
    try:
        d1.main(extension=extension, storage_hook=d2.METER.start, suite="phase-d3")
    finally:
        d2.METER.close()


if __name__ == "__main__":
    assert __debug__, "Assertions must be enabled"
    main()

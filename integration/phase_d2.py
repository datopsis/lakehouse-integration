"""On-demand D2: real credential gateway, private listener, STS expiry and load.

Reuses D1's disposable authenticated setup; the trusted supervisor seeds data
before redirecting every client catalog path to the gateway. No main cutover.
"""

import base64
import json
import math
import os
import ssl
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import auth_fixture
import phase_d1 as d1

ROOT = Path(__file__).resolve().parents[1]
CASES = (
    "D04_private_catalog_listener",
    "D04_all_routes",
    "D05_storage_expiry",
    "D06_refresh_revocation",
    "D06_restrict_first",
    "D2_cache_and_contention",
    "D2_operator_profile_checks",
)


def operator_credentials_isolated(sources, operator_directory):
    directory = Path(operator_directory).resolve()
    for value in sources:
        source = Path(value).resolve()
        if source == directory or source in directory.parents or directory in source.parents:
            return False
    return True


def sign(common, key, value):
    def encode(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=")

    text = encode(b'{"alg":"RS256","typ":"JWT"}') + b"." + encode(json.dumps(value).encode())
    signature = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", str(key)], input=text
    )
    return (text + b"." + encode(signature)).decode()


class Meter:
    """TLS STS relay counts actual upstream calls/statuses, never records secrets."""

    def __init__(self):
        self.calls = 0
        self.lock = threading.Lock()
        self.server = None
        self.endpoint = None

    def start(self, storage, common):
        import requests

        run = common.run
        network = json.loads(run("docker", "network", "inspect", common.NETWORK))[0]
        gateway = network["IPAM"]["Config"][0]["Gateway"]
        directory = common.WORK / "sts-meter"
        directory.mkdir()
        run(
            "openssl",
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=sts-meter",
            "-keyout",
            directory / "key.pem",
            "-out",
            directory / "req.pem",
        )
        (directory / "ext").write_text(
            "subjectAltName=IP:" + gateway + "\nextendedKeyUsage=serverAuth\n"
        )
        run(
            "openssl",
            "x509",
            "-req",
            "-in",
            directory / "req.pem",
            "-CA",
            storage.ca,
            "-CAkey",
            common.WORK / "ca/key.pem",
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            directory / "ext",
            "-out",
            directory / "cert.pem",
        )
        meter = self

        class Relay(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                data = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                session = requests.Session()
                session.trust_env = False
                # Preserve the endpoint's original HTTP headers through the TLS hop.
                headers = {
                    k: v
                    for k, v in self.headers.items()
                    if k.lower() not in ("connection", "content-length")
                }
                try:
                    response = session.post(
                        storage.endpoint + self.path,
                        data=data,
                        headers=headers,
                        verify=str(storage.ca),
                        timeout=10,
                    )
                    with meter.lock:
                        meter.calls += 1
                    self.send_response(response.status_code)
                    self.send_header(
                        "Content-Type", response.headers.get("Content-Type", "text/xml")
                    )
                    self.send_header("Content-Length", str(len(response.content)))
                    self.end_headers()
                    self.wfile.write(response.content)
                finally:
                    session.close()

        self.server = ThreadingHTTPServer((gateway, 0), Relay)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(directory / "cert.pem", directory / "key.pem")
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.endpoint = f"https://{gateway}:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()


def qualification(
    common, s1, catalog, state, key, tok, grant, client, results, save, record, profile_credential
):
    import catalog as catalog_module
    from fixture import container

    run, write, secret = common.run, common.write, common.secret
    work = common.WORK
    directory = work / "d2"
    directory.mkdir(mode=0o755)
    for name in ("clock", "operator-check", "client"):
        (directory / name).mkdir(mode=0o755)
    # Dedicated gateway client authority; no client engine mounts its key/cert.
    gateway_client_directory = directory / "client"
    run(
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-subj",
        "/CN=D2 gateway CA",
        "-keyout",
        gateway_client_directory / "ca-key",
        "-out",
        gateway_client_directory / "ca.pem",
    )
    run(
        "openssl",
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=catalog-gateway",
        "-keyout",
        gateway_client_directory / "key.pem",
        "-out",
        gateway_client_directory / "req",
    )
    (gateway_client_directory / "ext").write_text("extendedKeyUsage=clientAuth\n")
    run(
        "openssl",
        "x509",
        "-req",
        "-in",
        gateway_client_directory / "req",
        "-CA",
        gateway_client_directory / "ca.pem",
        "-CAkey",
        gateway_client_directory / "ca-key",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        gateway_client_directory / "ext",
        "-out",
        gateway_client_directory / "cert.pem",
    )
    identity = (gateway_client_directory / "cert.pem").read_text() + (
        gateway_client_directory / "key.pem"
    ).read_text()
    write(gateway_client_directory / "identity.pem", identity)
    run("sudo", "chown", "root:root", gateway_client_directory / "identity.pem")
    run("sudo", "chmod", "0440", gateway_client_directory / "identity.pem")
    # Reissue the existing loopback catalog leaf with localhost SAN as well.
    tls = work / ("catalog-" + catalog.name) / "tls"
    (directory / "server.ext").write_text(
        "subjectAltName=DNS:" + catalog.hostname + ",DNS:localhost\nextendedKeyUsage=serverAuth\n"
    )
    run(
        "sudo",
        "openssl",
        "req",
        "-new",
        "-key",
        tls / "server.key",
        "-subj",
        "/CN=" + catalog.hostname,
        "-out",
        directory / "server.req",
    )
    run(
        "openssl",
        "x509",
        "-req",
        "-in",
        directory / "server.req",
        "-CA",
        catalog.provider.ca,
        "-CAkey",
        work / "ca/key.pem",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        directory / "server.ext",
        "-out",
        directory / "server.crt",
    )
    run("sudo", "cp", directory / "server.crt", tls / "server.crt")
    run(
        "openssl",
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        directory / "clock-key",
    )
    run(
        "openssl",
        "pkey",
        "-in",
        directory / "clock-key",
        "-pubout",
        "-out",
        directory / "clock/public.pem",
    )
    # Every listed client is bound by verified JWT subject and client, never headers.
    machines = ("d1-reader", "d1-peer", "d1-writer", "trino-catalog", "operator", "lakekeeper")
    human_token = secret(catalog.provider.human()["access_token"])
    human_claims = common.decode(human_token)[1]
    # Lakekeeper canonicalizes endpoint URLs with a trailing slash. Pin the
    # exact stored value, after checking it is the fixture's intended endpoint;
    # the gateway deliberately compares the returned profile/config exactly.
    stored_endpoint = results["cases"]["sts_profile"]["evidence"]["profile_as_stored"]["endpoint"]
    assert stored_endpoint.rstrip("/") == catalog.storage.endpoint.rstrip("/")
    config = {
        "upstream": "https://localhost:8182",
        "public_base": catalog.base,
        "authz": "https://cedar:8443",
        "jwks": catalog.provider.discovery["jwks_uri"],
        "issuer": catalog.provider.issuer,
        "audiences": list(machines),
        "storage_endpoint": stored_endpoint,
        "storage_region": "local",
        "storage_path_style_access": True,
        "warehouses": {
            state["warehouse_id"]: {
                "project": "00000000-0000-0000-0000-000000000000",
                "name": d1.WAREHOUSE,
                "uuid": state["warehouse_id"],
                "root": "s3://" + d1.BUCKET + "/" + d1.PREFIX,
            }
        },
        "clients": [{"subject": m, "client": m, "team": m, "group": None} for m in machines],
    }
    config["clients"].append(
        {
            "subject": human_claims["sub"],
            "client": human_claims.get("azp", "lakekeeper"),
            "team": "lake-readers",
            "group": "lake-readers",
        }
    )
    write(directory / "config.json", config)
    (directory / "config.json").chmod(0o444)

    operator_dir = directory / "operator-check"
    run(
        "openssl",
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=profile-check-operator",
        "-keyout",
        operator_dir / "key.pem",
        "-out",
        operator_dir / "request.pem",
    )
    run(
        "openssl",
        "x509",
        "-req",
        "-in",
        operator_dir / "request.pem",
        "-CA",
        gateway_client_directory / "ca.pem",
        "-CAkey",
        gateway_client_directory / "ca-key",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        gateway_client_directory / "ext",
        "-out",
        operator_dir / "cert.pem",
    )
    write(
        operator_dir / "identity.pem",
        (operator_dir / "cert.pem").read_text() + (operator_dir / "key.pem").read_text(),
    )
    (operator_dir / "identity.pem").chmod(0o600)
    reviewed_profile = results["cases"]["sts_profile"]["evidence"]["profile_as_stored"]
    warehouse = state["warehouse_id"]
    assert str(uuid.UUID(warehouse)) == warehouse  # Required before any management mutation.
    write(
        operator_dir / "config.json",
        {
            "management": "https://localhost:8182",
            "warehouses": {
                warehouse: {
                    "uuid": warehouse,
                    "project": "00000000-0000-0000-0000-000000000000",
                    "name": d1.WAREHOUSE,
                    "profile": reviewed_profile,
                }
            },
        },
    )

    def operator_token():
        # Operator-only file: never mounted in the gateway or any client engine.
        write(operator_dir / "token", secret(tok("operator")))
        (operator_dir / "token").chmod(0o600)

    def private_command(command, input=None):
        pid = str(json.loads(run("docker", "inspect", catalog.proxy))[0]["State"]["Pid"])
        return subprocess.run(
            ["sudo", "nsenter", "-t", pid, "-n", *map(str, command)],
            input=input,
            text=True,
            capture_output=True,
            timeout=40,
            check=False,
        )

    def check_profile(expected_code=0, stage="before"):
        operator_token()
        result = private_command(
            [
                ROOT / ".venv/bin/python",
                auth_fixture.SOURCE / "scripts/check-profile.py",
                "--config",
                operator_dir / "config.json",
                "--token-file",
                operator_dir / "token",
                "--ca-file",
                catalog.provider.ca,
                "--identity-file",
                operator_dir / "identity.pem",
            ]
        )
        assert result.returncode == expected_code, (stage, result.returncode, result.stdout)
        if expected_code:
            assert result.stdout.strip() == "check-profile: FAIL (storage_profile_drift)", (
                result.stdout
            )
        else:
            assert result.stdout.strip() == "check-profile: PASS (1 warehouses)", result.stdout
        return {"stage": stage, "status": "pass", "operator_credential_outside_gateway": True}

    def update_profile(profile):
        operator_token()
        # Isolated fixture mutation only. Credentials travel via stdin, never argv/logs.
        program = """import json,ssl,sys,urllib.request
from pathlib import Path
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):raise RuntimeError('redirect refused')
try:
    config=json.loads(Path(sys.argv[1]).read_text()); token=Path(sys.argv[2]).read_text().strip()
    warehouse=next(iter(config['warehouses']))
    context=ssl.create_default_context(cafile=sys.argv[3]); context.load_cert_chain(sys.argv[4])
    request=urllib.request.Request(config['management']+'/management/v1/warehouse/'+warehouse+'/storage',
        data=sys.stdin.buffer.read(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'},method='POST')
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=context))
    with opener.open(request,timeout=20) as response: assert response.status==200
except Exception:
    print('fixture profile update: FAIL');sys.exit(1)
print('fixture profile update: PASS')
"""
        result = private_command(
            [
                ROOT / ".venv/bin/python",
                "-c",
                program,
                operator_dir / "config.json",
                operator_dir / "token",
                catalog.provider.ca,
                operator_dir / "identity.pem",
            ],
            input=json.dumps(
                {"storage-profile": profile, "storage-credential": profile_credential}
            ),
        )
        assert result.returncode == 0, result.stdout

    stop = threading.Event()
    observations = {}

    def clock_worker():
        while not stop.is_set():
            try:

                def observe(name):
                    target = {
                        "gateway": "catalog-gateway",
                        "lakekeeper": catalog.backend,
                        "sts": "s3",
                        "storage": "s3",
                    }[name]
                    started = time.time_ns()
                    observed = int(run("docker", "exec", target, "date", "+%s%N"))
                    finished = time.time_ns()
                    return name, {
                        "measured_at": finished // 1_000_000_000,
                        "offset_us": (observed - (started + finished) // 2) // 1000,
                        "uncertainty_us": (finished - started) // 2000 + 1,
                    }

                with ThreadPoolExecutor(max_workers=4) as pool:
                    nodes = dict(pool.map(observe, ("gateway", "lakekeeper", "sts", "storage")))
                assert all(
                    abs(n["offset_us"]) + n["uncertainty_us"] <= 2_500_000 for n in nodes.values()
                )
                timestamp = int(time.time())
                evidence = {
                    "iss": "datopsis-clock-collector",
                    "aud": "catalog-gateway",
                    "iat": timestamp,
                    "exp": timestamp + 3,
                    "jti": str(uuid.uuid4()),
                    "nodes": nodes,
                }
                value = sign(common, directory / "clock-key", evidence)
                temporary = directory / "clock/evidence.partial"
                temporary.write_text(value)
                temporary.chmod(0o444)
                temporary.replace(directory / "clock/evidence.jwt")
                observations.pop("last_error", None)
                observations.update(
                    {
                        "pairwise_bound_ms": 2
                        * max(
                            (abs(n["offset_us"]) + n["uncertainty_us"]) / 1000
                            for n in nodes.values()
                        ),
                        "node_count": 4,
                        "method": "measured realtime clocks on same kernel/time namespace",
                    }
                )
            except Exception as exc:
                # No refresh of old evidence on a failed observation.
                observations["last_error"] = type(exc).__name__
            stop.wait(0.25)

    # All services share the runner's kernel/time namespace. Verify this, then
    # measure each service's realtime clock on every signed observation.
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    for target in (catalog.backend, "s3"):
        assert run("docker", "exec", target, "cat", "/proc/sys/kernel/random/boot_id") == boot
        assert run("docker", "exec", target, "readlink", "/proc/self/ns/time") == os.readlink(
            "/proc/self/ns/time"
        )
    gateway_env = {
        "AUTHZ_TLS_CERT": "/tls/server.crt",
        "AUTHZ_TLS_KEY": "/tls/server.key",
        "AUTHZ_KEY_FILE": "/run/gateway-key",
        "AUTHZ_CA_FILE": "/ca/ca.pem",
        "AUTHZ_DATABASE_URL_FILE": "/run/cedar-db-url",
        "AUTHZ_DATABASE_CA_FILE": "/ca/ca.pem",
        "AUTHZ_LISTEN": "127.0.0.1:8444",
        "CATALOG_CONFIG_FILE": "/config.json",
        "CATALOG_CLOCK_FILE": "/clock/evidence.jwt",
        "CATALOG_CLOCK_PUBLIC_KEY_FILE": "/clock/public.pem",
        "CATALOG_UPSTREAM_IDENTITY_FILE": "/client.pem",
    }
    mounts = [
        (tls, "/tls"),
        (catalog.provider.ca, "/ca/ca.pem"),
        (work / "gateway-key", "/run/gateway-key"),
        (work / "cedar-db-url", "/run/cedar-db-url"),
        (directory / "config.json", "/config.json"),
        (directory / "clock", "/clock"),
        (gateway_client_directory / "identity.pem", "/client.pem"),
    ]
    container(
        "catalog-gateway",
        "localhost/authz-serve:s1",
        ["catalog-gateway"],
        env=gateway_env,
        mounts=mounts,
        network="container:" + catalog.proxy,
        extra=["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true"],
    )
    assert (
        run("docker", "exec", "catalog-gateway", "cat", "/proc/sys/kernel/random/boot_id") == boot
    )
    assert run(
        "docker", "exec", "catalog-gateway", "readlink", "/proc/self/ns/time"
    ) == os.readlink("/proc/self/ns/time")
    # Give serve the same public clock evidence for lifecycle transitions.
    cedar = json.loads(run("docker", "inspect", "cedar"))[0]
    cedar_env = dict(item.split("=", 1) for item in cedar["Config"]["Env"])
    cedar_env.update(
        {
            "CATALOG_CLOCK_FILE": "/clock/evidence.jwt",
            "CATALOG_CLOCK_PUBLIC_KEY_FILE": "/clock/public.pem",
        }
    )
    cedar_mounts = [(m["Source"], m["Destination"]) for m in cedar["Mounts"] if m["Type"] == "bind"]
    cedar_mounts.append((directory / "clock", "/clock"))
    run("docker", "rm", "-fv", "cedar")
    container(
        "cedar",
        "localhost/authz-serve:s1",
        ["serve"],
        env=cedar_env,
        mounts=cedar_mounts,
        network="container:fga-postgres",
        extra=["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true"],
    )
    thread = threading.Thread(target=clock_worker, daemon=True)
    thread.start()
    # Locate the generated profile by actual mount (no hardcoded helper path).
    proxy = json.loads(run("docker", "inspect", catalog.proxy))[0]
    profile = (
        Path(next(m["Source"] for m in proxy["Mounts"] if m["Destination"] == "/etc/nginx/profile"))
        / "nginx.conf"
    )
    text = profile.read_text()
    assert "proxy_pass https://127.0.0.1:8182;" in text
    profile.write_text(
        text.replace("proxy_pass https://127.0.0.1:8182;", "proxy_pass https://127.0.0.1:8444;")
    )
    run("docker", "kill", "--signal=HUP", catalog.proxy)
    original_run = catalog_module.run
    cache = {"enabled": True}

    def backend_run(*args, **kwargs):
        args = list(args)
        if "localhost/lakekeeper-datopsis:s1" in args:
            index = args.index("localhost/lakekeeper-datopsis:s1")
            args[index:index] = [
                "-v",
                f"{gateway_client_directory / 'ca.pem'}:/gateway-ca.pem:ro",
                "-e",
                "CATALOG_GATEWAY_CLIENT_CA_FILE=/gateway-ca.pem",
                "-e",
                "LAKEKEEPER__CACHE__STC__ENABLED=" + str(cache["enabled"]).lower(),
            ]
        return original_run(*args, **kwargs)

    def restart(enabled):
        cache["enabled"] = enabled
        assert catalog.backend
        run("docker", "rm", "-fv", catalog.backend)
        with patch.object(catalog_module, "run", backend_run):
            catalog.start_backend()

    def mutate(value):
        catalog.http.request(
            "POST",
            "https://cedar:8443/mutate",
            headers={"Authorization": "Bearer " + key},
            json=value,
        ).raise_for_status()

    def grant_select(subject, table):
        # Trusted fixture setup uses the existing owner channel. Management
        # stays inaccessible through the public catalog gateway.
        assert subject in ("oidc~d1-reader", "oidc~trino-catalog")
        table_id = state["ids"][table]
        assert str(uuid.UUID(table_id)) == table_id
        expected = {
            "subject": {"kind": "User", "id": subject},
            "resource": {"kind": "Table", "id": table_id},
            "access": "select",
        }
        mutate({"op": "grant", "grant": expected, "remove": False})
        snapshot = catalog.http.json(
            "POST",
            "https://cedar:8443/snapshot",
            headers={"Authorization": "Bearer " + key},
        )
        assert expected in snapshot["grants"], "fixture select grant was not persisted"

    def bind():
        for name, id_ in state["ids"].items():
            mutate(
                {
                    "op": "bind_catalog",
                    "table": id_,
                    "warehouse": state["warehouse_id"],
                    "root": "s3://" + d1.BUCKET + "/" + state["keys"][name],
                }
            )

    def request(name="a", who="d1-reader", suffix="", method="GET", body=None, bearer=None):
        token = bearer or secret(tok(who))
        response = catalog.http.request(
            method,
            catalog.base
            + f"/catalog/v1/{state['warehouse_id']}/namespaces/d1/tables/{name}"
            + suffix,
            headers={"Authorization": "Bearer " + token},
            json=body,
        )
        return response

    def issue(name="a", who="d1-reader", suffix=""):
        response = request(name, who, suffix)
        assert response.status_code == 200, response.status_code
        credential = d1.credential(response.json())
        credential["fingerprint"] = d1.fingerprint(credential["access"])
        for field in ("access", "secret", "token"):
            secret(credential[field])
        return credential, response.json()

    def deny(response):
        assert not d1.has_credential(response.text), "credential escaped denial"

    try:
        restart(INITIAL_CACHE)
        bind()
        gateway = json.loads(run("docker", "inspect", "catalog-gateway"))[0]
        assert all("MANAGEMENT" not in value for value in gateway["Config"]["Env"])
        assert operator_credentials_isolated([m["Source"] for m in gateway["Mounts"]], operator_dir)
        profile_before = common.wait(lambda: check_profile(stage="before"))
        common.wait(lambda: (directory / "clock/evidence.jwt").exists())
        try:
            control, body = common.wait(lambda: issue())
        except Exception:
            results["initial_issuance_diagnostics"] = {
                "clock": dict(observations),
                "sts_calls": METER.calls,
                "storage_endpoint": stored_endpoint,
            }
            save()
            raise
        if AFTER_SETUP:
            # D3 reuses this exact gateway setup and runs its own cases instead.
            AFTER_SETUP(
                SimpleNamespace(
                    run=run,
                    write=write,
                    secret=secret,
                    work=work,
                    directory=directory,
                    gateway_client_directory=gateway_client_directory,
                    tls=tls,
                    config=config,
                    gateway_env=gateway_env,
                    mounts=mounts,
                    catalog=catalog,
                    state=state,
                    key=key,
                    tok=tok,
                    client=client,
                    results=results,
                    save=save,
                    record=record,
                    private_command=private_command,
                    request=request,
                    issue=issue,
                    deny=deny,
                    mutate=mutate,
                    grant_select=grant_select,
                    human_token=human_token,
                    human_claims=human_claims,
                    observations=observations,
                )
            )
            return

        def listener():
            # Actual client processes/namespaces are launched without static keys.
            import auth_sail

            original_container = auth_sail.container

            def sail_container(name, image, *args, **kwargs):
                if name.startswith("sail-"):
                    env = dict(kwargs.get("env") or {})
                    env = {k: v for k, v in env.items() if not k.startswith(("AWS_", "S3_"))}
                    kwargs["env"] = env
                return original_container(name, image, *args, **kwargs)

            with patch.object(auth_sail, "container", sail_container):
                auth_sail.launch(
                    catalog, {"a": secret(tok("d1-reader")), "b": secret(tok("d1-peer"))}
                )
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
            principal = "oidc~" + common.decode(human)[1]["sub"]
            with (
                patch.object(auth_trino, "write", trino_write),
                patch.object(auth_trino, "container", trino_container),
            ):
                sql, trino_tls = auth_trino.start(
                    catalog, run("sudo", "cat", work / "trino-key").strip(), {principal: human}
                )
            rows = sql(principal, "SELECT id FROM iceberg.d1.a ORDER BY id")
            assert rows == {"rows": [[1], [2]]}, rows
            pyiceberg = client(secret(tok("d1-writer")), "a", [{"op": "read"}])
            assert pyiceberg["reads"] == [[{"id": 1}, {"id": 2}]], pyiceberg
            targets = {"PyIceberg": None, "Sail-a": "sail-a", "Sail-b": "sail-b", "Trino": "trino"}
            checked = {}
            proxy_pid = str(json.loads(run("docker", "inspect", catalog.proxy))[0]["State"]["Pid"])
            listeners = run("sudo", "nsenter", "-t", proxy_pid, "-n", "ss", "-H", "-lnt")
            assert "127.0.0.1:8182" in listeners and "127.0.0.1:8183" in listeners
            for line in listeners.splitlines():
                if line.split()[3].endswith((":8182", ":8183", ":8444")):
                    assert line.split()[3].startswith("127.0.0.1:"), line
            for label, target in targets.items():
                command = [
                    ".venv/bin/python",
                    "-c",
                    'import socket,sys\nfor port in (8182,8183):\n try: socket.create_connection((sys.argv[1],port),timeout=2)\n except (ConnectionRefusedError,TimeoutError,OSError): pass\n else: raise AssertionError("private listener reachable")\n',
                    catalog.address,
                ]
                if target:
                    obj = json.loads(run("docker", "inspect", target))[0]
                    command = ["sudo", "nsenter", "-t", str(obj["State"]["Pid"]), "-n", *command]
                    assert not obj["HostConfig"]["PortBindings"]
                run(*command)
                checked[label] = "connection refused before HTTP/JWT"
            for target in (catalog.proxy, catalog.backend, "catalog-gateway"):
                obj = json.loads(run("docker", "inspect", target))[0]
                assert not obj["HostConfig"]["PortBindings"]
                assert all(not bindings for bindings in obj["NetworkSettings"]["Ports"].values())
            return {
                "client_namespaces": checked,
                "distinct_client_identities": {
                    "PyIceberg": "d1-writer",
                    "Sail-a": "d1-reader",
                    "Sail-b": "d1-peer",
                    "Trino": "trino-catalog",
                },
                "trino_rows": rows,
                "trino_tls": trino_tls,
                "pyiceberg": pyiceberg,
                "catalog_listener_not_published": True,
                "listeners": listeners,
            }

        record("D04_private_catalog_listener", listener, required=True)

        def routes():
            inventory = json.loads((auth_fixture.SOURCE / "evaluation/d2/routes.json").read_text())
            grant_select("oidc~d1-reader", "b")
            grant_select("oidc~trino-catalog", "b")
            mutate(
                {
                    "op": "catalog_tag",
                    "resource": {"kind": "Table", "id": state["ids"]["b"]},
                    "restricted": True,
                }
            )
            for delegation in ("vended-credentials", "client-managed", "remote-signing", None):
                for item in inventory["issuance_routes"]:
                    path = (
                        item["path"]
                        .replace("{warehouse}", state["warehouse_id"])
                        .replace("/namespaces/ns/", "/namespaces/d1/")
                        .replace("/tables/table", "/tables/b")
                    )
                    for who in ("d1-reader", "trino-catalog"):
                        headers = {"Authorization": "Bearer " + secret(tok(who))}
                        if delegation:
                            headers["X-Iceberg-Access-Delegation"] = delegation
                        response = catalog.http.request(
                            item["method"],
                            catalog.base + path,
                            headers=headers,
                            json={
                                "name": "blocked",
                                "metadata-location": "s3://"
                                + d1.BUCKET
                                + "/"
                                + state["keys"]["a"]
                                + "/metadata/other.json",
                            }
                            if item["method"] == "POST"
                            else None,
                        )
                        deny(response)
            issue()
            return {
                "route_count": len(inventory["issuance_routes"]),
                "delegation_variants": 4,
                "protected_direct_and_unqualified_trino": "no credential",
                "valid_control": "PASS",
            }

        record("D04_all_routes", routes, required=True)

        def revocation():
            old = secret(tok("d1-reader"))
            root = f"/catalog/v1/{state['warehouse_id']}/namespaces/d1/tables/a/credentials"
            credential, _ = issue()
            started = time.monotonic()
            mutate(
                {
                    "op": "grant",
                    "grant": {
                        "subject": {"kind": "User", "id": "oidc~d1-reader"},
                        "resource": {"kind": "Table", "id": state["ids"]["a"]},
                        "access": "select",
                    },
                    "remove": True,
                }
            )
            response = catalog.http.request(
                "GET", catalog.base + root, headers={"Authorization": "Bearer " + old}
            )
            deny(response)
            elapsed = time.monotonic() - started
            assert elapsed <= 5
            grant_select("oidc~d1-reader", "a")
            issue()
            subject = human_claims["sub"]
            url = catalog.provider.base + "/auth/v1/users/" + subject
            user = catalog.provider.http.json("GET", url, headers=catalog.provider.admin)
            response = catalog.http.request(
                "GET", catalog.base + root, headers={"Authorization": "Bearer " + human_token}
            )
            assert response.status_code == 200 and d1.has_credential(response.text)
            start_group = time.monotonic()
            try:
                catalog.provider.remove_group(subject)
                time.sleep(0.3)
                response = catalog.http.request(
                    "GET", catalog.base + root, headers={"Authorization": "Bearer " + human_token}
                )
                deny(response)
                group_delay = time.monotonic() - start_group
                assert group_delay <= 5
            finally:
                catalog.provider.http.request(
                    "PUT", url, headers=catalog.provider.admin, json=user
                ).raise_for_status()
            time.sleep(0.3)
            return {
                "live_group_refusal_s": group_delay,
                "grant_refusal_s": elapsed,
                "old_token_reused": True,
                "old_credential_expiry_ms": credential["expires_at_ms"],
            }

        record("D06_refresh_revocation", revocation, required=True)

        def measurements():
            def audit_json(query):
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

            measured = []
            for enabled in (True, False):
                restart(enabled)
                bind()
                common.wait(lambda: issue("a"))
                issue("a", "d1-peer")
                for concurrency in (1, 8, 32):
                    audit_start = int(audit_json("SELECT COALESCE(max(id),0) FROM authz_audit"))
                    calls = METER.calls
                    latencies = []
                    success = 0
                    fingerprints = set()
                    tokens = {who: secret(tok(who)) for who in ("d1-reader", "d1-peer")}
                    started = time.monotonic()

                    def load(index):
                        before = time.monotonic()
                        who = "d1-reader" if index % 2 == 0 else "d1-peer"
                        response = request("a", who, suffix="/credentials", bearer=tokens[who])
                        elapsed = time.monotonic() - before
                        if response.status_code == 200 and d1.has_credential(response.text):
                            # Return private material only to the supervisor.
                            # Registration writes one shared durable redaction
                            # inventory and must run on its single main thread.
                            return elapsed, d1.credential(response.json())
                        deny(response)
                        return elapsed, None

                    with ThreadPoolExecutor(max_workers=concurrency) as pool:
                        for elapsed, credential in pool.map(load, range(max(8, concurrency * 2))):
                            latencies.append(elapsed)
                            if credential:
                                for field in ("access", "secret", "token"):
                                    secret(credential[field])
                                success += 1
                                fingerprints.add(d1.fingerprint(credential["access"]))
                    duration = time.monotonic() - started
                    refusal_audit = audit_json(
                        "SELECT COALESCE(json_agg(row_to_json(t)),'[]'::json) FROM ("
                        "SELECT principal, result->>'refusal_code' AS refusal_code, reason, "
                        "count(*) AS count FROM authz_audit WHERE NOT decision AND id > "
                        + str(audit_start)
                        + " GROUP BY principal, result->>'refusal_code', reason "
                        "ORDER BY principal, refusal_code, reason) t"
                    )
                    latencies.sort()
                    assert success > 0, "no successful issuance under load"
                    measured.append(
                        {
                            "cache_enabled": enabled,
                            "concurrency": concurrency,
                            "attempts": len(latencies),
                            "success": success,
                            "refused": len(latencies) - success,
                            "refusal_audit": refusal_audit,
                            "issuances_per_s": success / duration,
                            "p50_ms": latencies[len(latencies) // 2] * 1000,
                            "p95_ms": latencies[math.ceil(0.95 * len(latencies)) - 1] * 1000,
                            "max_ms": latencies[-1] * 1000,
                            "sts_calls": METER.calls - calls,
                            "sts_calls_per_load": (METER.calls - calls) / len(latencies),
                            "sts_calls_per_s": (METER.calls - calls) / duration,
                            "distinct_sessions": len(fingerprints),
                            "clock": dict(observations),
                        }
                    )
                    results["measurements"] = measured
                    save()
            results["measurements"] = measured
            return measured

        record("D2_cache_and_contention", measurements, required=True)
        # Capture a fresh cache-off session, then restrict and wait at its actual
        # expiry. This one wait supplies both expiry and drain/residual evidence.
        credential, metadata = issue()
        import botocore.session
        from botocore.config import Config as S3Config

        s3 = botocore.session.Session().create_client(
            "s3",
            endpoint_url=catalog.storage.endpoint,
            region_name="local",
            verify=str(catalog.storage.ca),
            aws_access_key_id=credential["access"],
            aws_secret_access_key=credential["secret"],
            aws_session_token=credential["token"],
            config=S3Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}),
        )
        object_key = d1.object_key(metadata["metadata-location"])
        expires = credential["expires_at_ms"] / 1000
        revoked = time.time()
        mutate(
            {
                "op": "catalog_tag",
                "resource": {"kind": "Table", "id": state["ids"]["a"]},
                "restricted": True,
            }
        )
        deny(request(suffix="/credentials"))
        catalog.http.request(
            "POST",
            "https://cedar:8443/catalog/reconcile",
            headers={"Authorization": "Bearer " + key},
            json={},
        ).raise_for_status()

        def residual():
            s3.get_object(Bucket=d1.BUCKET, Key=object_key)["Body"].read()
            from botocore.exceptions import ClientError

            parts = credential["token"].split(".")
            assert len(parts) == 3
            changed = parts.copy()
            changed[2] = ("A" if changed[2][0] != "A" else "B") + changed[2][1:]
            claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
            policy = (
                json.loads(claims["spol"]) if isinstance(claims["spol"], str) else claims["spol"]
            )
            policy["Statement"][0]["Resource"] = "*"
            claims["spol"] = json.dumps(policy)
            changed_policy = parts.copy()
            changed_policy[1] = (
                base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
            )
            for tampered in (".".join(changed), ".".join(changed_policy)):
                secret(tampered)
                invalid = botocore.session.Session().create_client(
                    "s3",
                    endpoint_url=catalog.storage.endpoint,
                    region_name="local",
                    verify=str(catalog.storage.ca),
                    aws_access_key_id=credential["access"],
                    aws_secret_access_key=credential["secret"],
                    aws_session_token=tampered,
                    config=S3Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}),
                )
                try:
                    invalid.get_object(Bucket=d1.BUCKET, Key=object_key)
                except ClientError as exc:
                    assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 403
                else:
                    raise AssertionError("tampered temporary credential accepted")
            s3.get_object(Bucket=d1.BUCKET, Key=object_key)["Body"].read()
            time.sleep(max(0, expires + 6 - time.time()))

            try:
                s3.get_object(Bucket=d1.BUCKET, Key=object_key)
            except ClientError as exc:
                assert exc.response["ResponseMetadata"]["HTTPStatusCode"] == 403
            else:
                raise AssertionError("expired credential still accepted")
            refused_at = time.time()
            assert refused_at - revoked <= 910
            control, _ = issue("c")
            valid = botocore.session.Session().create_client(
                "s3",
                endpoint_url=catalog.storage.endpoint,
                region_name="local",
                verify=str(catalog.storage.ca),
                aws_access_key_id=control["access"],
                aws_secret_access_key=control["secret"],
                aws_session_token=control["token"],
                config=S3Config(s3={"addressing_style": "path"}, retries={"max_attempts": 1}),
            )
            # A listing inside C is the permitted unexpired control.
            valid.list_objects_v2(Bucket=d1.BUCKET, Prefix=state["keys"]["c"] + "/")
            return {
                "residual_s": refused_at - revoked,
                "expires_at": expires,
                "expired_refused": True,
                "tampered_token_and_policy_refused": True,
                "fresh_control": True,
                "clock": dict(observations),
            }

        record("D05_storage_expiry", residual, required=True)

        def restriction():
            catalog.http.request(
                "POST",
                "https://cedar:8443/catalog/reconcile",
                headers={"Authorization": "Bearer " + key},
                json={},
            ).raise_for_status()
            snapshot = catalog.http.json(
                "POST",
                "https://cedar:8443/snapshot",
                headers={"Authorization": "Bearer " + key},
                json={},
            )
            table = snapshot["catalog"][state["ids"]["a"]]
            assert (
                table["classification"] == "enforcing_engine_only"
                and table["rule_state"] == "effective"
            )
            assert table["drain_until"] >= int(expires) + 5
            deny(request(suffix="/credentials"))
            return {
                "state": table["rule_state"],
                "drain_until": table["drain_until"],
                "expired_credential_refused": True,
            }

        record("D06_restrict_first", restriction, required=True)

        def operator_profiles():
            after = check_profile(stage="after")
            drifted = dict(reviewed_profile, **{"sts-token-validity-seconds": 3600})
            try:
                update_profile(drifted)
                drift = check_profile(expected_code=1, stage="deliberate_live_drift")
            finally:
                update_profile(reviewed_profile)
            restored = check_profile(stage="restored")
            return {
                "before": profile_before,
                "after": after,
                "drift_refused": drift,
                "restored": restored,
                "gateway_management_credential": False,
            }

        record("D2_operator_profile_checks", operator_profiles, required=True)
        results["summary"] = {case: results["cases"][case]["status"] for case in CASES}
        save()
        assert all(results["cases"][case]["status"] == "pass" for case in CASES)
    finally:
        stop.set()
        thread.join(timeout=5)


METER = Meter()
# Set only by phase_d3: Lakekeeper cache mode at setup, and the D3 case runner.
INITIAL_CACHE = True
AFTER_SETUP = None


def main():
    evidence = json.loads((ROOT / "reports/phase-d2-pins.json").read_text())
    auth_fixture.PINS.update(evidence["effective"])
    d1.CASES = CASES
    d1.BLOCKED = {}
    original_profile = d1.storage_profile

    def profile(*args, **kwargs):
        value = original_profile(*args, **kwargs)
        assert METER.endpoint
        value["sts-endpoint"] = METER.endpoint
        return value

    d1.storage_profile = profile
    try:
        d1.main(extension=qualification, storage_hook=METER.start)
    finally:
        METER.close()


if __name__ == "__main__":
    main()

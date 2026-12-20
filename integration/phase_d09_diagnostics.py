"""D09 diagnostic-only metadata capture; never converts a failed gate to passing.

The token observer forwards Authorization/body unchanged over verified TLS. No
header/body is logged. During an IdP outage its 502 is explicitly distinguished
from a Rauthy response: this additional hop is diagnostic, not new qualification.
"""

import json
import re
import subprocess
import time
from unittest.mock import patch
from urllib.parse import urlsplit

CATALOG_LOG = """    log_format d09_raw escape=json
        '{"method":"$request_method","request_uri":"$request_uri","status":$status}';
    access_log /dev/stdout d09_raw if=$is_application_request;"""
OAUTH_LOG = "io.trino=INFO\norg.apache.iceberg.rest.auth.OAuth2Util=DEBUG\norg.apache.iceberg.rest.auth.OAuth2Manager=DEBUG\n"


def catalog_logging(text):
    changed, count = re.subn(
        r"    log_format tls_json escape=json.*?    access_log[^;]+;", CATALOG_LOG, text, flags=re.S
    )
    assert count == 1, "unique existing catalog access log required"
    return changed


def token_config(endpoint):
    target = urlsplit(endpoint)
    assert target.scheme == "https" and target.hostname and not target.query and not target.fragment
    assert target.path == "/auth/v1/oidc/token", "unexpected Rauthy token path"
    servers = []
    for port in (8443, 8444):
        servers.append(
            f"""server {{
        listen {port} ssl;
        ssl_certificate /tls/cert.pem;
        ssl_certificate_key /tls/key.pem;
        location = /health {{ access_log off; return 200; }}
        location = {target.path} {{
            proxy_pass https://{target.netloc};
            proxy_ssl_verify on;
            proxy_ssl_trusted_certificate /ca/ca.pem;
            proxy_ssl_server_name on;
            proxy_ssl_name {target.hostname};
            proxy_set_header Host {target.netloc};
            proxy_http_version 1.1;
            proxy_set_header Connection "";
            proxy_next_upstream off;
            proxy_connect_timeout 5s;
            proxy_read_timeout 30s;
            proxy_request_buffering on;
        }}
        location / {{ return 404; }}
    }}"""
        )
    return (
        """worker_processes 1;
pid /tmp/nginx.pid;
error_log /dev/stderr crit;
events { worker_connections 128; }
http {
    include /tmp/nginx-crypto/http.conf;
    client_body_temp_path /tmp/body;
    proxy_temp_path /tmp/proxy;
    fastcgi_temp_path /tmp/nginx-fastcgi;
    uwsgi_temp_path /tmp/nginx-uwsgi;
    scgi_temp_path /tmp/nginx-scgi;
    client_body_buffer_size 16k;
    client_max_body_size 16k;
    map $request_body $grant {
        default "other_or_missing";
        "~(^|&)grant_type=client_credentials(&|$)" "client_credentials";
        "~(^|&)grant_type=(urn:ietf:params:oauth:grant-type:token-exchange|urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange)(&|$)" "token_exchange";
    }
    log_format metadata escape=json '{"at_s":$msec,"port":$server_port,"grant":"$grant","status":$status,"upstream_status":"$upstream_status"}';
    access_log /dev/stdout metadata;
    """
        + "\n".join(servers)
        + "\n}\n"
    )


class Diagnostics:
    def __init__(self, common):
        self.common = common
        self.started = False
        self.ports = []
        self.startup_failure = None

    def catalog_run(self, original, *args, **kwargs):
        # CedarCatalog has already copied the pin's profile into a writable
        # runtime directory. Edit only that generated copy, before docker run.
        if args[:2] == ("docker", "run"):
            for arg in args:
                if isinstance(arg, str) and arg.endswith(":/etc/nginx/profile:ro"):
                    from pathlib import Path

                    directory = Path(arg.removesuffix(":/etc/nginx/profile:ro"))
                    assert self.common.WORK in directory.parents, "never edit owner source"
                    path = directory / "nginx.conf"
                    path.write_text(catalog_logging(path.read_text()))
        return original(*args, **kwargs)

    def endpoint(self, provider, index):
        if self.startup_failure:
            raise RuntimeError(self.startup_failure)
        if not self.started:
            import fixture

            directory = self.common.WORK / "d09-token-observer"
            directory.mkdir()
            config = directory / "nginx.conf"
            config.write_text(token_config(provider.discovery["token_endpoint"]))
            config.chmod(0o444)
            try:
                # The shared launcher registers its name automatically. Defer
                # runner hostname registration until the process/config check;
                # Docker's network aliases are still created normally.
                with patch.object(fixture, "host"):
                    fixture.container(
                        "d09-token-observer",
                        "localhost/nginx-ubi:integration",
                        ["-c", "/config/nginx.conf", "-g", "daemon off;"],
                        network=self.common.NETWORK,
                        mounts=[
                            (directory, "/config"),
                            (fixture.leaf("d09-token"), "/tls"),
                            (provider.ca, "/ca/ca.pem"),
                        ],
                        extra=["--network-alias", "d09-token"],
                    )
                state = json.loads(
                    self.common.run(
                        "docker", "inspect", "--format", "{{json .State}}", "d09-token-observer"
                    )
                )
                if state.get("Running") is not True:
                    raise RuntimeError("token observer exited before hostname registration")
                self.common.run(
                    "docker",
                    "exec",
                    "d09-token-observer",
                    "nginx",
                    "-t",
                    "-c",
                    "/config/nginx.conf",
                )
            except Exception as exc:
                from phase_d3 import sanitized_measurement_response

                self.startup_failure = sanitized_measurement_response(str(exc), self.common.clean)
                self.common.save(
                    "d09-token-observer-startup.json",
                    {
                        "error": self.startup_failure,
                        "logs": self.logs("d09-token-observer", lambda _: True),
                    },
                )
                raise RuntimeError(self.startup_failure) from exc
            self.common.save(
                "d09-token-observer-startup.json", {"running": True, "nginx_config_test": "pass"}
            )
            self.common.host("d09-token-observer", "d09-token")
            self.common.wait(
                lambda: (
                    provider.http.request("GET", "https://d09-token:8443/health").status_code == 200
                )
            )
            self.started = True
        port = 8443 + index
        assert port in (8443, 8444)
        self.ports.append(port)
        return f"https://d09-token:{port}/auth/v1/oidc/token"

    def logs(self, container, predicate, since=None):
        from phase_d3 import sanitized_measurement_response

        proc = subprocess.run(
            ["docker", "logs", "--timestamps", *(["--since", since] if since else []), container],
            capture_output=True,
            text=True,
            check=False,
        )
        return [
            sanitized_measurement_response(line, self.common.clean)
            for line in (proc.stdout + proc.stderr).splitlines()
            if predicate(line)
        ]

    def audit(self, broker, head):
        # Only refusal codes, never arbitrary audit result/body values.
        return json.loads(
            broker.sql(
                "SELECT COALESCE(json_agg(row_to_json(a) ORDER BY a.id),'[]'::json) FROM ("
                "SELECT id, principal, reason, decision, result->>'refusal_code' AS refusal_code "
                "FROM authz_audit WHERE id > " + str(int(head)) + " AND "
                "reason='catalog_request_refused' ORDER BY id) a;"
            )
        )

    def snapshot(self, c, label, broker=None, head=0):
        value = {
            "captured_at_s": time.time(),
            "token_observer": self.logs("d09-token-observer", lambda s: '"grant":' in s),
            "catalog_raw_requests": self.logs(c.catalog.proxy, lambda s: '"request_uri":' in s),
            "trino_oauth": self.logs(
                "trino",
                lambda s: any(
                    term in s
                    for term in (
                        "OAuth2",
                        "refresh token",
                        "Refresh",
                        "refresh-token",
                        "oauth2",
                        "Caused by:",
                        "RESTException",
                        "ServiceFailureException",
                        "ConnectException",
                        "Connection refused",
                        "BadRequest",
                    )
                ),
            ),
            "rauthy_errors": self.logs(
                c.catalog.provider.container,
                lambda s: any(term in s for term in ("B64 decoding", "ERROR", "TokenIssued")),
            ),
            "gateway_refusals": self.audit(broker, head) if broker else [],
            "topology": "Trino token-endpoint -> diagnostic nginx -> verified TLS Rauthy; "
            "Authorization and body forwarded unchanged; issuer/JWKS/catalog paths unchanged",
            "outage_caveat": "observer status 502 with upstream_status 502 is a proxy transport "
            "failure, not an HTTP response from stopped Rauthy; this hop changes the outage error surface",
        }
        c.results.setdefault("d09_diagnostic", {})[label] = value
        c.save()
        return value

    def recovery(self, renewal, c, broker):
        """Only after ordinary acceptance results are sealed, before its removal."""
        from phase_d3 import sanitized_measurement_response

        entry = renewal.instances[0]
        provider = entry["provider"]
        probes = []
        c.results.setdefault("d09_diagnostic", {})["ordinary_recovery_probes"] = probes

        def probe(label, user):
            head = int(broker.sql("SELECT COALESCE(max(id),0) FROM authz_audit;"))
            value = {"label": label, "started_at_s": time.time()}
            probes.append(value)
            c.save()
            try:
                value["response"] = sanitized_measurement_response(
                    entry["sql"](user, "SELECT count(*) FROM iceberg.d1.a"), self.common.clean
                )
            except Exception as exc:  # diagnostic only, never an acceptance result
                value["error"] = sanitized_measurement_response(str(exc), self.common.clean)
            value["finished_at_s"] = time.time()
            value["gateway_refusals"] = self.audit(broker, head)
            c.save()

        original_user = c.state["alice"]
        probe("retained_engine_original_identity", original_user)
        fresh = self.common.secret(
            provider.human(email="continuing-a@idp.test", password=provider.password)[
                "access_token"
            ]
        )
        fresh_user = "oidc~" + self.common.decode(fresh)[1]["sub"]
        entry["tokens"][fresh_user] = fresh
        probe("retained_engine_fresh_identity_session", fresh_user)
        self.snapshot(c, "ordinary_before_restart", broker)
        self.common.run("docker", "restart", "--time", "10", "trino")
        self.common.wait(
            lambda: (
                provider.http.json("GET", "https://trino:8443/v1/info").get("starting") is False
            ),
            180,
        )
        probe("restarted_engine_original_identity", original_user)
        self.snapshot(c, "ordinary_after_restart", broker)

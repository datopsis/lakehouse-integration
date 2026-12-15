"""Selected-algorithm evidence from existing positive operations, never probes.

No capture bytes reach disk/artifacts. The privileged helper emits only public
ServerHello metadata. Missing/fragmented, unattributed and unexercised paths are
unknown, never presumed hybrid. This report does not certify profile agility.
"""

import json
import os
import re
import ssl
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# Entire negative/probe windows are excluded; their handshakes cannot qualify
# actual application operations. Their separate mandatory assertions still run.
EXCLUDED = re.compile(
    r"TLS_|negative|isolation|outage|impersonation|arbitrary_path|extraction|certificate", re.I
)
OWNERS = {
    "trino": "trino-ubi",
    "catalog": "lakekeeper-ubi",
    "lakekeeper": "lakekeeper-ubi",
    "sail": "sail-ubi",
    "master": "seaweedfs-ubi",
    "volume": "seaweedfs-ubi",
    "filer": "seaweedfs-ubi",
    "s3": "seaweedfs-ubi",
    "rauthy": "rauthy-ubi",
    "cedar": "datopsis-authz",
    "gateway": "datopsis-authz",
}


def docker_endpoints():
    ids = subprocess.check_output(["docker", "ps", "-aq"], text=True).split()
    if not ids:
        return {}
    objects = json.loads(subprocess.check_output(["docker", "inspect", *ids], text=True))
    endpoints = {}
    by_id = {obj["Id"]: obj for obj in objects}
    for obj in objects:
        name = obj["Name"].lstrip("/")
        if any(part in name for part in ("relay", "impostor", "probe", "negative", "canary")):
            continue
        namespace = obj
        mode = obj["HostConfig"].get("NetworkMode", "")
        if mode.startswith("container:"):
            identity = mode.removeprefix("container:")
            namespace = by_id.get(identity) or next(
                (o for o in objects if o["Name"].lstrip("/") == identity), obj
            )
        for network in namespace["NetworkSettings"]["Networks"].values():
            if network["IPAddress"]:
                endpoints.setdefault(network["IPAddress"], []).append(
                    name + " (" + obj["Config"]["Image"] + ")"
                )
    return {ip: sorted(names) for ip, names in endpoints.items()}


def role(name, port=None):
    text = name.lower()
    # The authz fixture shares PostgreSQL's namespace. Its SQL listener and
    # authz HTTPS listener have the same IP, so server attribution needs a port.
    if port == 5432 and "localhost/postgresql-" in text:
        return "postgres"
    if port == 8181 and "localhost/nginx-ubi:" in text:
        return "catalog"
    if port == 8445 and "localhost/authz" in text:
        return "gateway"
    if port is None and "localhost/authz" in text and "localhost/lakekeeper-" in text:
        return "unknown"  # Gateway and Lakekeeper both initiate TLS from this IP.
    # Deployment names can contain the IdP's name (e.g. idp-proxy-rauthy),
    # which does not make the catalog proxy a Rauthy server. Prefer image identity.
    for image, identity in (
        ("trino-ubi:", "trino"),
        ("lakekeeper-ubi:", "lakekeeper"),
        ("lakekeeper-authz:", "lakekeeper"),
        ("rauthy-ubi:", "rauthy"),
        ("sail-ubi:", "sail"),
    ):
        if "localhost/" + image in text:
            return identity
    if "localhost/authz" in text:
        return "gateway" if "gateway" in text else "cedar"
    if "localhost/postgresql-" in text:
        return "postgres"
    if "localhost/nginx-ubi:" in text:
        return "trino" if "trino" in text else "sail" if "sail" in text else "catalog"
    for candidate in (
        "trino",
        "gateway",
        "sail",
        "cedar",
        "rauthy",
        "catalog",
        "lakekeeper",
        "postgres",
        "master",
        "volume",
        "filer",
        "s3",
    ):
        if candidate in text:
            return candidate
    return "unknown"


def hop(client, server, port):
    if port == 5432:
        return "H10"
    if server == "trino":
        return "H01"
    if server == "rauthy":
        return "H04" if client == "trino" else "H05"
    if server == "gateway":
        return "H12" if port == 50051 else "H07"
    if server == "cedar":
        if client in ("catalog", "lakekeeper"):
            return "H09"
        return "H04" if client == "trino" else "H06"
    if server in ("catalog", "lakekeeper"):
        return {"trino": "H02", "gateway": "H08", "sail": "H13"}.get(client, "H15")
    if server == "s3":
        return {"trino": "H03", "catalog": "H11", "lakekeeper": "H11", "sail": "H13"}.get(
            client, "H14" if client in ("master", "filer", "volume", "s3") else "H15"
        )
    if server in ("master", "volume", "filer"):
        return "H14"
    if server == "sail":
        return "H12"
    return "unmapped"


def classify(group, protocol, attributed=True):
    if not attributed or protocol != "TLSv1.3":
        return "unknown"
    if group == "X25519MLKEM768":
        return "hybrid"
    if group in ("X25519", "X448", "secp256r1", "secp384r1", "secp521r1"):
        return "classical-residual"
    return "unknown"


def report(hellos, windows, architecture, pins):
    rows = []
    for hello in hellos:
        matching = [
            w
            for w in windows
            if w["start"] <= hello["timestamp"] <= w["end"]
            and w["success"]
            and not EXCLUDED.search(w["operation"])
        ]
        if not matching:
            continue
        # Attribute nested record callbacks to their narrowest positive operation.
        window = min(matching, key=lambda w: w["end"] - w["start"])
        endpoints = window["endpoints"]
        clients = endpoints.get(hello["client_ip"], [])
        servers = endpoints.get(hello["server_ip"], [])
        if not servers:
            continue  # Synthetic listeners/removed ephemeral fixtures don't qualify.
        client_name = "+".join(clients) if clients else "fixture-runner (library unresolved)"
        server_name = "+".join(servers)
        c, s = role(client_name), role(server_name, hello["server_port"])
        if not clients and window["operation"] == "startup":
            continue  # Do not count readiness/capability probes as application use.
        if not clients and s == "trino":
            client_name = "Python fixture Trino HTTP client (urllib/requests; host OpenSSL)"
        elif not clients and window["operation"].startswith("T2_pyiceberg"):
            client_name = (
                "PyIceberg REST (requests)"
                if s in ("catalog", "lakekeeper")
                else "PyIceberg/PyArrowFileIO AWS C++ S3"
                if s == "s3"
                else client_name
            )
        elif not clients and "pyiceberg" in window["operation"].lower():
            client_name = "PyIceberg fixture client (FileIO library not uniquely attributed)"
        attributed = c != "unknown" or client_name.startswith(("PyIceberg", "Python fixture Trino"))
        identifier = hop(c, s, hello["server_port"])
        attributed = attributed and s != "unknown" and identifier != "unmapped"
        classification = classify(hello["group"], hello["protocol"], attributed)
        owner = (
            "datopsis-authz" if "authz" in client_name else OWNERS.get(c, "lakehouse-integration")
        )
        profile = (
            "hybrid-pq"
            if s in ("postgres", "catalog", "lakekeeper", "sail", "trino")
            else "native settings (named-profile coverage incomplete)"
        )
        reason = {
            "hybrid": "Selected X25519MLKEM768 in a real positive-operation window; no claim about signatures or other connections.",
            "classical-residual": "Measured classical selection under current shipped client/server settings; provider-level blocker is not established by this capture.",
            "unknown": "Missing/unknown selected group, non-TLS1.3, or client/library attribution unresolved; not a hybrid pass.",
        }[classification]
        if classification == "unknown" and c == "unknown" and len(clients) > 1:
            reason = "Multiple service processes share the client namespace; selected group measured but originating process unresolved."
        rows.append(
            {
                "hop": identifier,
                "client": client_name,
                "server": server_name,
                "protocol": hello["protocol"],
                "group": hello["group"],
                "cipher": hello["cipher"],
                "profile": profile,
                "classification": classification,
                "reason": reason,
                "owner": owner,
                "operation": window["operation"],
                "measurement": "passive ServerHello selection during existing fixture operation",
                "connection": {
                    key: hello[key]
                    for key in ("client_ip", "client_port", "server_ip", "server_port")
                },
                "timestamp": hello["timestamp"],
                "handshake": hello["handshake"],
                "complete_hello": hello["complete_hello"],
                "certificate_signature": "unknown (encrypted in TLS1.3; not inferred from wire)",
                "profile_digest": "unknown (not attested by ServerHello)",
            }
        )
    observed = {row["hop"] for row in rows}
    for number in range(1, 17):
        identifier = f"H{number:02}"
        if identifier not in observed:
            rows.append(
                {
                    "hop": identifier,
                    "client": None,
                    "server": None,
                    "protocol": None,
                    "group": None,
                    "cipher": None,
                    "profile": None,
                    "classification": "unknown",
                    "owner": "lakehouse-integration",
                    "reason": "No attributable fresh ServerHello in a successful positive operation; not exercised, pre-existing, resumed, IPv6 or fragmented traffic may be unobserved.",
                }
            )
    return {
        "schema": 1,
        "architecture": architecture,
        "pins": pins,
        "java_variant": os.environ.get("TRINO_JAVA_VARIANT", "java25"),
        "runner_openssl": ssl.OPENSSL_VERSION,
        "scope": "Selected KEX only. Partial coverage; never hybrid everywhere.",
        "capture_limits": "IPv4, bounded first ServerHello packet; no packet/key/secret retention; split packets and unknown numeric IDs remain unknown.",
        "rows": rows,
    }


def postgres_sessions():
    """Live real libpq/sqlx sessions, corroborating wire KEX without inventing it."""
    listing = subprocess.check_output(
        ["docker", "ps", "--format", "{{.Names}} {{.Image}}"], text=True
    )
    query = (
        "SELECT COALESCE(json_agg(json_build_object('client_ip',a.client_addr,"
        "'client_port',a.client_port,'backend_start',extract(epoch from a.backend_start),"
        "'protocol',s.version,'cipher',s.cipher,'bits',s.bits)), '[]'::json) "
        "FROM pg_stat_ssl s JOIN pg_stat_activity a USING(pid) "
        "WHERE s.ssl AND a.client_addr IS NOT NULL"
    )
    observations = []
    for line in listing.splitlines():
        name, image = line.split(maxsplit=1)
        if "localhost/postgresql-" not in image:
            continue
        result = subprocess.run(
            [
                "docker",
                "exec",
                name,
                "psql",
                "-XAt",
                "-h",
                "/tmp",
                "-U",
                "postgres",
                "-d",
                "postgres",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                query,
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        observations.append(
            {
                "server": name,
                "sessions": json.loads(result.stdout) if result.returncode == 0 else [],
                "status": "observed" if result.returncode == 0 else "unknown",
                "group": None,
                "note": "pg_stat_ssl supplies protocol/cipher, never KEX group proof.",
            }
        )
    return observations


def nginx_selections(windows):
    """Supplement wire evidence with the pinned profiles' selected $ssl_curve."""
    listing = subprocess.check_output(
        ["docker", "ps", "--format", "{{.Names}} {{.Image}}"], text=True
    )
    observations = []
    for line in listing.splitlines():
        name, image = line.split(maxsplit=1)
        if "localhost/nginx-ubi:" not in image:
            continue
        result = subprocess.run(
            ["docker", "logs", name], capture_output=True, text=True, timeout=10
        )
        for entry in result.stdout.splitlines():
            try:
                log = json.loads(entry)
            except ValueError:
                continue
            # Only actual successful catalog/SQL/Spark operations, no health or
            # independent TLS probes. URI/token/header content is not retained.
            uri = log.get("uri", "")
            if not (200 <= log.get("status", 0) < 400) or not uri.startswith(
                ("/catalog/v1/", "/v1/statement", "/v1/task", "/spark.connect.")
            ):
                continue
            from datetime import datetime

            timestamp = datetime.fromisoformat(log["timestamp"]).timestamp()
            matching = [
                w
                for w in windows
                if w["start"] - 1 <= timestamp < w["end"] + 1
                and w["success"]
                and not EXCLUDED.search(w["operation"])
            ]
            if not matching:
                continue
            observations.append(
                {
                    "server": name,
                    "protocol": log.get("tls_protocol"),
                    "group": log.get("tls_group"),
                    "cipher": log.get("tls_cipher"),
                    "session_reused": log.get("tls_session_reused"),
                    "operation": min(matching, key=lambda w: w["end"] - w["start"])["operation"],
                    "client": "not logged; corroboration only, no per-library attribution",
                    "source": "nginx $ssl_curve (selected), not $ssl_curves (offered)",
                }
            )
    # Grouping avoids retaining one row per streamed frame in Spark operations.
    return list({json.dumps(row, sort_keys=True): row for row in observations}.values())


def stop_worker(directory):
    pidfile = directory / "pid"
    if not pidfile.exists():
        return
    value = pidfile.read_text().strip()
    if not re.fullmatch(r"[1-9][0-9]*", value):
        raise ValueError("Invalid owned capture PID")
    process = Path("/proc") / value / "cmdline"
    if not process.exists():
        return
    command = process.read_bytes().split(b"\0")
    if (
        str(ROOT / "integration/tls_wire.py").encode() not in command
        or str(directory).encode() not in command
    ):
        raise ValueError("Refusing to signal a PID not owned by this capture")
    subprocess.run(["sudo", "-n", "kill", "-INT", value], check=True)


class Capture:
    def __init__(self, suite):
        if not re.fullmatch(r"[a-z0-9-]+", suite):
            raise ValueError("Invalid capture suite")
        self.directory = ROOT / ".runtime" / ("tls-evidence-" + suite)
        self.windows = []
        self.direct = []
        self.process = None

    def start(self):
        self.directory.mkdir(parents=True)
        errors = (self.directory / "worker.log").open("w")
        try:
            self.process = subprocess.Popen(
                [
                    "sudo",
                    "-n",
                    sys.executable,
                    str(ROOT / "integration/tls_wire.py"),
                    str(self.directory),
                ],
                stdout=subprocess.DEVNULL,
                stderr=errors,
            )
        finally:
            errors.close()
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            ready = self.directory / "ready"
            diagnostic = self.directory / "tcpdump.log"
            if ready.exists() and diagnostic.exists() and "listening on" in diagnostic.read_text():
                return
            if self.process.poll() is not None:
                break
            time.sleep(0.05)
        if self.process.poll() is None:
            stop_worker(self.directory)
            self.process.wait(timeout=10)
        raise RuntimeError("TLS metadata collector did not start; inspect private worker.log")

    def wrap(self, operation, function):
        def measured(*args, **kwargs):
            started, success = time.time(), False
            try:
                value = function(*args, **kwargs)
                success = True
                if isinstance(value, dict) and "negotiated_tls" in value:
                    selection = value["negotiated_tls"]
                    assert selection["classification"] == classify(
                        selection["group"], selection["protocol"]
                    )
                    self.direct.append({**selection, "operation": operation})
                return value
            finally:
                ended = time.time()
                self.windows.append(
                    {
                        "operation": operation,
                        "start": started,
                        "end": ended,
                        "success": success,
                        "endpoints": docker_endpoints(),
                    }
                )

        return measured

    def finish(self, destination):
        stop_worker(self.directory)
        if self.process is not None:
            self.process.wait(timeout=15)
            if self.process.returncode:
                raise RuntimeError("TLS metadata collector failed; no measurement pass")
        hellos = json.loads((self.directory / "hellos.json").read_text())
        pins = json.loads((ROOT / "images.lock.json").read_text())
        builds = ROOT / "reports/builds.json"
        if builds.exists():
            pins = {k: v.get("revision") for k, v in json.loads(builds.read_text()).items()}
        evidence = report(hellos, self.windows, os.environ["INTEGRATION_ARCH"], pins)
        direct_hops = {r["hop"] for r in self.direct}
        evidence["rows"] = [
            r for r in evidence["rows"] if not (r["hop"] in direct_hops and r.get("client") is None)
        ] + self.direct
        evidence["pg_stat_ssl"] = postgres_sessions()
        evidence["nginx_selected_groups"] = nginx_selections(self.windows)
        evidence["coverage"] = (
            "partial"
            if any(r["classification"] == "unknown" for r in evidence["rows"])
            else "observed inventory only"
        )
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(evidence, indent=2) + "\n")
        # Raw metadata stays private. No capture bytes were ever written to disk.
        return {
            "rows": len(evidence["rows"]),
            "unknown": sum(r["classification"] == "unknown" for r in evidence["rows"]),
        }


def observe(common, name, function):
    capture = getattr(common, "PQ_CAPTURE", None)
    return capture.wrap(name, function) if capture is not None else function


def stop_orphans():
    for directory in (ROOT / ".runtime").glob("tls-evidence-*"):
        stop_worker(directory)

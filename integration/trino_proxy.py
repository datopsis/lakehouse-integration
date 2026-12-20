"""Guarded same-namespace Trino ingress. No image/launcher bypass or wider limits."""

import base64
import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

SETTINGS = {
    "http-server.authentication.type": "JWT",
    "http-server.http.enabled": "true",
    "http-server.http.port": "8081",
    "http-server.https.enabled": "true",
    "http-server.https.port": "8444",
    "http-server.process-forwarded": "true",
    "http-server.authentication.allow-insecure-over-http": "false",
    "internal-communication.https.required": "true",
    "discovery.uri": "https://127.0.0.1:8444",
}
NODE = {"node.bind-ip": "127.0.0.1", "node.internal-address": "127.0.0.1"}
ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / ".sources/nginx-ubi/examples/profiles/trino/nginx.conf"


def properties(text, settings):
    lines = text.splitlines()
    keys = [line.split("=", 1)[0] for line in lines if line and not line.startswith("#")]
    if len(keys) != len(set(keys)):
        raise ValueError("Duplicate Trino property")
    kept = [line for line in lines if line.split("=", 1)[0] not in settings]
    return "\n".join(kept + [key + "=" + value for key, value in settings.items()]) + "\n"


def configure(directory):
    directory = Path(directory)
    for name, settings in (("config.properties", SETTINGS), ("node.properties", NODE)):
        path = directory / name
        path.write_text(properties(path.read_text(), settings))


def b64(value):
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def sign(key, claims, algorithm="RS256"):
    header = {"alg": algorithm, "typ": "JWT"}
    unsigned = b64(json.dumps(header).encode()) + "." + b64(json.dumps(claims).encode())
    signature = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", str(key)], input=unsigned.encode()
    )
    return unsigned + "." + b64(signature)


def baseline_jwt(directory):
    directory = Path(directory)
    directory.mkdir(mode=0o700)
    key, public = directory / "signing.key", directory / "public.pem"
    subprocess.run(
        [
            "openssl",
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:3072",
            "-out",
            str(key),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    key.chmod(0o600)
    subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-pubout", "-out", str(public)],
        check=True,
        capture_output=True,
    )
    now = int(time.time())
    claims = {
        "iss": "https://fixture.invalid",
        "aud": "lakehouse-integration",
        "sub": "integration",
        "iat": now,
        "exp": now + 7200,
    }
    return sign(key, claims), public, claims


def launch(container, tls, *, owner="trino", name="trino-proxy"):
    """Use fixture admission/cleanup label; share the owner network namespace only."""
    if not owner or not name:
        raise ValueError("Missing Trino/proxy container identity")
    existing = subprocess.run(["docker", "inspect", name], capture_output=True, text=True)
    if existing.returncode == 0:
        obj = json.loads(existing.stdout)[0]
        assert (obj["Config"].get("Labels") or {}).get("datopsis.idp-bakeoff") == "true"
        assert obj.get("Id"), "Refusing empty proxy container ID"
        subprocess.run(["docker", "rm", "-fv", obj["Id"]], check=True, capture_output=True)
    container(
        name,
        "localhost/nginx-ubi:integration",
        ["-c", "/etc/nginx/profile/nginx.conf", "-g", "daemon off;"],
        env={"NGINX_CRYPTO_PROFILE": "hybrid-pq"},
        network="container:" + owner,
        mounts=[(PROFILE, "/etc/nginx/profile/nginx.conf"), (tls, "/etc/nginx/tls")],
        extra=[
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--user",
            "10001:0",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
        ],
    )


def proxy_tls(tls, run):
    """Issue a separate frontend key; never give nginx Trino's internal key."""
    destination = Path(tls).parent / "proxy-tls"
    if destination.exists():
        assert {p.name for p in destination.iterdir()} == {"server.crt", "server.key"}
        return destination
    destination.mkdir()
    signing = Path(tls).parent / "proxy-signing"
    signing.mkdir()
    run(
        "openssl",
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-subj",
        "/CN=trino",
        "-keyout",
        destination / "server.key",
        "-out",
        signing / "request.pem",
    )
    (signing / "extensions").write_text("subjectAltName=DNS:trino\nextendedKeyUsage=serverAuth\n")
    ca = ROOT / ".runtime/idp/ca"
    run(
        "openssl",
        "x509",
        "-req",
        "-in",
        signing / "request.pem",
        "-CA",
        ca / "ca.pem",
        "-CAkey",
        ca / "key.pem",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        signing / "extensions",
        "-out",
        destination / "server.crt",
    )
    run("sudo", "chown", "root:root", destination / "server.key")
    run("sudo", "chmod", "0440", destination / "server.key")
    (destination / "server.crt").chmod(0o444)
    return destination


def jwt_negatives(request, token, user="integration"):
    """Every refusal goes through nginx 8443; forwarded-header spoofing cannot log in."""
    header, claims, signature = token.split(".")
    changed = ("A" if signature[0] != "A" else "B") + signature[1:]
    tokens = {
        "missing": "",
        "bad-signature": header + "." + claims + "." + changed,
        "none": b64(b'{"alg":"none"}') + "." + claims + ".",
    }
    results = {}
    for name, value in tokens.items():
        for spoof in (False, True):
            headers = {
                "X-Trino-User": user,
                "Authorization": "Bearer " + value if value else "",
            }
            if spoof:
                headers.update(
                    {
                        "Forwarded": "for=127.0.0.1;proto=https;host=trusted.invalid",
                        "X-Forwarded-Proto": "https",
                        "X-Forwarded-For": "127.0.0.1",
                    }
                )
            response = request(headers)
            status = response if isinstance(response, int) else response.status_code
            assert status == 401, (name, spoof, status)
            results[name + ("-spoofed" if spoof else "")] = status
    response = request(
        {
            "X-Trino-User": user,
            "Authorization": "Bearer " + token,
            "X-Forwarded-Proto": "http",
            "X-Forwarded-Host": "untrusted.invalid",
            "Forwarded": "for=untrusted;proto=http;host=untrusted.invalid",
        }
    )
    status = response if isinstance(response, int) else response.status_code
    assert status == 200, ("valid JWT with spoofed forwarding headers", status)
    results["valid-spoofed-forwarding"] = status
    return results


PEER_SCRIPT = """import concurrent.futures,json,socket,sys
pairs=json.loads(sys.argv[1])
def check(pair):
    host,port=pair
    try:
        with socket.create_connection((host,port),timeout=1): return [host,port,'CONNECTED']
    except ConnectionRefusedError: return [host,port,'refused']
    except OSError as error: return [host,port,type(error).__name__]
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    print(json.dumps(list(pool.map(check,pairs))))
"""


def namespace_inode(pid):
    if not isinstance(pid, int) or pid <= 0:
        raise ValueError("Invalid owned container PID")
    value = subprocess.check_output(
        ["sudo", "stat", "-Lc", "%i", f"/proc/{pid}/ns/net"], text=True
    ).strip()
    if not value.isdecimal() or int(value) <= 0:
        raise ValueError("Invalid network namespace inode")
    return int(value)


def no_bypass(owner="trino", proxy="trino-proxy"):
    """Every running peer namespace, all non-loopback target addresses, both ports.

    Combine the active peer tests with exact listener inventory in the caller;
    network-unreachable alone never proves that a listener is loopback-only.
    """
    if not owner or not proxy:
        raise ValueError("Missing Trino/proxy container identity")
    ids = subprocess.check_output(["docker", "ps", "-q"], text=True).split()
    objects = json.loads(subprocess.check_output(["docker", "inspect", *ids], text=True))
    target = next(o for o in objects if o["Name"].lstrip("/") == owner or o["Id"] == owner)
    front = next(o for o in objects if o["Name"].lstrip("/") == proxy or o["Id"] == proxy)
    assert front["HostConfig"]["NetworkMode"] in (
        "container:" + target["Id"],
        "container:" + target["Name"].lstrip("/"),
    )
    from tls_checks import listeners

    found, raw = listeners(target["State"]["Pid"])
    assert found == {("tcp", "loopback", 8081), ("tcp", "loopback", 8444), ("tcp", "any", 8443)}, (
        found,
        raw,
    )
    assert not target["HostConfig"]["PortBindings"]
    assert front["HostConfig"]["ReadonlyRootfs"] and not front["HostConfig"]["PortBindings"]
    assert {m["Destination"] for m in front["Mounts"] if m["Type"] == "bind"} == {
        "/etc/nginx/profile/nginx.conf",
        "/etc/nginx/tls",
    }
    target_ns = namespace_inode(target["State"]["Pid"])
    assert namespace_inode(front["State"]["Pid"]) == target_ns
    addresses = sorted(
        {
            n[field]
            for n in target["NetworkSettings"]["Networks"].values()
            for field in ("IPAddress", "GlobalIPv6Address")
            if n.get(field)
        }
    )
    assert addresses, "Missing Trino network addresses"
    pairs = [(address, port) for address in addresses for port in (8081, 8444)]
    peers = [o for o in objects if o["Id"] not in (target["Id"], front["Id"])]

    def check(peer):
        pid = peer["State"]["Pid"]
        assert pid > 0
        assert namespace_inode(pid) != target_ns, "Unexpected peer shares Trino namespace"
        result = subprocess.check_output(
            [
                "sudo",
                "nsenter",
                "-t",
                str(pid),
                "-n",
                "--",
                sys.executable,
                "-I",
                "-c",
                PEER_SCRIPT,
                json.dumps(pairs),
            ],
            text=True,
            timeout=10,
        )
        rows = json.loads(result)
        assert len(rows) == len(pairs) and all(row[2] != "CONNECTED" for row in rows), (
            peer["Name"],
            rows,
        )
        return peer["Name"].lstrip("/"), rows

    with ThreadPoolExecutor(max_workers=4) as pool:
        result = dict(pool.map(check, peers))
    assert len(result) == len(peers)
    return {"same_namespace": True, "peer_count": len(peers), "attempts": result}


def hybrid_sql(token, runtime, network, frontend):
    """Real authenticated SQL over a capable pinned OpenSSL client, not a probe.

    Use the already built nginx image's OpenSSL tool. HTTP and the token travel
    directly over verified TLS; no additional proxy or plaintext listener.
    """
    import hashlib
    import http.client
    import io
    import uuid

    profile = ROOT / ".sources/nginx-ubi/container/crypto-profiles/hybrid-pq.profile"
    settings = dict(line.split("=", 1) for line in profile.read_text().splitlines() if line)
    group = settings["groups"].split(":")[0]
    assert group == "X25519MLKEM768", "Named profile no longer prefers the qualified hybrid"
    digest = hashlib.sha256(profile.read_bytes()).hexdigest()
    nonce = "pq-sql-" + uuid.uuid4().hex
    path, method, body = "/v1/statement", "POST", b"SELECT 42 AS pq_ingress_control"
    rows, deadline = [], time.monotonic() + 60
    while True:
        headers = (
            f"{method} {path} HTTP/1.1\r\nHost: trino:8443\r\nConnection: close\r\n"
            f"Authorization: Bearer {token}\r\nX-Trino-User: integration\r\n"
            f"X-Request-ID: {nonce}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n\r\n"
        ).encode()
        result = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-i",
                "--network",
                network,
                "--user",
                "10001:0",
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--pids-limit=64",
                "-v",
                f"{Path(runtime) / 'tls/trust'}:/trust:ro",
                "--entrypoint",
                "openssl",
                "localhost/nginx-ubi:integration",
                "s_client",
                "-quiet",
                "-connect",
                "trino:8443",
                "-servername",
                "trino",
                "-CAfile",
                "/trust/ca.crt",
                "-verify_return_error",
                "-verify_hostname",
                "trino",
                "-tls1_3",
                "-groups",
                group,
            ],
            input=headers + body,
            capture_output=True,
            timeout=35,
            check=True,
        )

        class ResponseSocket:
            def makefile(self, *args, **kwargs):
                return io.BytesIO(result.stdout)

        response = http.client.HTTPResponse(ResponseSocket())
        response.begin()
        data = response.read()
        assert response.status == 200, (response.status, data.decode()[:500])
        page = json.loads(data)
        assert "error" not in page, page.get("error")
        rows.extend(page.get("data", []))
        if "nextUri" not in page:
            break
        uri = page["nextUri"]
        assert uri.startswith("https://trino:8443/"), uri
        method, path, body = "GET", uri.removeprefix("https://trino:8443"), b""
        assert time.monotonic() < deadline, "PQ SQL pagination timeout"
    assert rows == [[42]], rows
    result = subprocess.run(
        ["docker", "logs", frontend], capture_output=True, text=True, check=True
    )
    assert "sha256=" + digest in result.stdout + result.stderr, (
        "nginx runtime profile digest mismatch"
    )
    matching = []
    for line in result.stdout.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get("request_id") == nonce and row.get("status") == 200:
            matching.append(row)
    assert matching, "No correlated real SQL nginx access log"
    row = next((r for r in matching if r.get("tls_group") in (group, "0x11ec")), None)
    assert row is not None, {"groups": [r.get("tls_group") for r in matching]}
    assert row["tls_protocol"] == "TLSv1.3", row["tls_protocol"]
    return {
        "rows": [[42]],
        "negotiated_tls": {
            "hop": "H01",
            "client": "nginx-ubi/OpenSSL (authenticated Trino HTTP SQL client)",
            "server": "nginx Trino ingress 8443",
            "protocol": row["tls_protocol"],
            "group": group,
            "cipher": row["tls_cipher"],
            "profile": "hybrid-pq",
            "profile_digest": digest,
            "classification": "hybrid",
            "owner": "nginx-ubi",
            "reason": "Real SELECT42 returned exact rows; request ID correlated with server $ssl_curve.",
            "measurement": "nginx $ssl_curve selected for an authenticated SQL operation",
        },
    }

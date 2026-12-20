"""Compose pinned slice 4a acceptance helpers with this repo's TLS/storage pins.

No owner checkout is edited. Runtime entry points require a disposable Actions job.
"""

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / ".sources/datopsis-authz"
PINS = json.loads((ROOT / "images.lock.json").read_text())
# Trino uses Java Matcher.replaceAll: an unanchored (.*) also replaces the
# empty suffix, producing oidc~<subject>oidc~ and an unknown live-group identity.
TRINO_JWT_USER_PATTERN = r"^(.+)$"


def load(suite):
    import subprocess

    assert os.environ.get("GITHUB_ACTIONS") == "true", "T13 runtime is CI-only"
    assert (
        subprocess.check_output(["git", "-C", str(SOURCE), "rev-parse", "HEAD"], text=True).strip()
        == PINS["datopsis-authz"]
    )
    assert not subprocess.check_output(
        ["git", "-C", str(SOURCE), "diff", "HEAD"], text=True
    ).strip()
    sys.path.extend(
        str(path)
        for path in (
            SOURCE / "evaluation/s1",
            SOURCE / "evaluation/s2",
            ROOT / "evaluation/authz",
            ROOT / "evaluation/idp",
        )
    )
    import catalog
    import common
    import fixture
    import rauthy

    common.OUT = ROOT / "reports/t13" / suite
    rauthy.REVISION = PINS["rauthy-ubi"]
    rauthy.IMAGE = "localhost/rauthy-ubi:integration"
    catalog.PROXY_IMAGE = "localhost/nginx-ubi:integration"
    original = fixture.container

    def hardened(name, image, *args, **kwargs):
        # Reuse the existing reviewed PostgreSQL image for a separate authz DB.
        if image == "localhost/postgresql-ubi:integration":
            image = "localhost/postgresql-lakekeeper-ubi:integration"
        extra = list(kwargs.get("extra", ()))
        if name in ("master", "volume", "filer"):
            # A read-only root still needs a private writable data volume.
            # Anonymous volumes are removed by the fixture's docker rm -fv.
            extra += ["--volume", "/data"]
        for option in ("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true"):
            if not any(str(item).split(":")[0] == option.split(":")[0] for item in extra):
                extra.append(option)
        if not any(str(item).startswith("/tmp:") for item in extra):
            extra += ["--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777"]
        kwargs["extra"] = extra
        return original(name, image, *args, **kwargs)

    fixture.container = hardened
    import s1_fixture

    original_setup = s1_fixture.setup

    def setup(*args, **kwargs):
        catalog, operator, key = original_setup(*args, **kwargs)
        record = args[1]
        record("slice4c_credentials", lambda: credentials(common, catalog, key), required=True)
        return catalog, operator, key

    s1_fixture.setup = setup
    from tls_evidence import Capture

    common.PQ_CAPTURE = Capture(suite)
    common.PQ_CAPTURE.start()
    return common, s1_fixture


def cleanup(common):
    from auth_redact import redact_reports, retain

    capture = getattr(common, "PQ_CAPTURE", None)
    capture_error = None
    if capture is not None:
        try:
            capture.finish(common.OUT / "tls-negotiation.json")
        except Exception as error:
            capture_error = error
        common.PQ_CAPTURE = None
    try:
        names = common.run("docker", "ps", "--format", "{{.Names}}").splitlines()
        if "trino" in names and "trino-proxy" in names:
            from trino_proxy import no_bypass

            common.save("trino-no-bypass.json", no_bypass())
    except Exception as error:
        capture_error = error
    values = list(common.SECRETS)
    inventory = common.WORK / "secrets.json"
    if inventory.exists():
        stored = json.loads(inventory.read_text())
        assert isinstance(stored, list) and all(isinstance(value, str) for value in stored)
        values.extend(stored)
    values = retain(ROOT / ".runtime/t13-secrets.json", values)
    common.cleanup()
    for network in common.run(
        "docker", "network", "ls", "-q", "--filter", "name=^(authz-backend|slice1-idp)$"
    ).split():
        common.run("docker", "network", "rm", network)
    redact_reports(ROOT / "reports", values, include_root_logs=False)
    # Interrupted D09 runs may still have private token tmpfs mounts. Containers
    # are gone; unmount only these two exact fixture-owned paths before removal.
    import subprocess

    for team in ("a", "b"):
        mount = common.WORK / "d09" / (team + "-tokens")
        if subprocess.run(["mountpoint", "-q", str(mount)], check=False).returncode == 0:
            common.run("sudo", "umount", mount)
    common.run("sudo", "rm", "-rf", common.WORK)
    if capture_error is not None:
        raise RuntimeError("TLS evidence failed; services cleaned up") from capture_error


def credentials(common, catalog, admin_key):
    """Exercise credential scope in both disposable native acceptance profiles."""
    from urllib.parse import urlsplit

    work = common.WORK

    def read(name):
        return common.run("sudo", "cat", work / name).strip()

    gateway_key, trino_key = read("gateway-key"), read("trino-key")
    assert len({admin_key, gateway_key, trino_key}) == 3
    owner, runtime = (urlsplit(read(name)) for name in ("cedar-owner-db-url", "cedar-db-url"))
    assert owner.username != runtime.username and runtime.username != "openfga"
    assert owner.password != runtime.password
    headers = {"Authorization": "Bearer " + gateway_key}
    response = catalog.http.request(
        "POST", "https://cedar:8443/sail/groups", headers=headers, json="oidc~operator"
    )
    assert response.status_code == 200, response.status_code
    # Re-submit an existing grant: a valid body, with no destructive operation.
    from s1_fixture import snapshot

    state = snapshot(catalog, admin_key)
    assert state["grants"]
    response = catalog.http.request(
        "POST",
        "https://cedar:8443/mutate",
        headers=headers,
        json={"op": "grant", "grant": state["grants"][0], "remove": False},
    )
    assert response.status_code in (401, 403), response.status_code
    response_status = response.status_code
    assert snapshot(catalog, admin_key) == state
    response = catalog.http.request(
        "POST",
        "https://cedar:8443/mutate",
        headers={"Authorization": "Bearer " + admin_key},
        json={
            "op": "put",
            "resource": {"kind": "Namespace", "id": "bad\nresource"},
            "parent": None,
            "owner": None,
        },
    )
    assert response.status_code == 400, response.status_code
    assert snapshot(catalog, admin_key) == state
    return {
        "owner_runtime_logins_distinct": True,
        "serve_runtime_login": runtime.username,
        "three_distinct_api_keys": True,
        "gateway_groups": 200,
        "gateway_mutate_refused": response_status,
        "control_character_id": 400,
    }

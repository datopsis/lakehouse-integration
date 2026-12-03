"""Real PyIceberg client for Phase D1, run in a scrubbed process with no static key.

Input (stdin JSON): uri, warehouse, token, table, operations and fingerprints of
keys this client must never hold. Output (stdout JSON): rows, outcomes and only
SHA-256 fingerprints of credential identifiers, never credential values.
"""

import hashlib
import json
import os
import sys
import time

TEMPORARY = ("s3.access-key-id", "s3.secret-access-key", "s3.session-token")
STATIC_ENV = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "AWS_ROLE_ARN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "S3_ACCESS_KEY_ID",
    "S3_SECRET_ACCESS_KEY",
)


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def no_static_credentials():
    """The process has no key of its own: no env, files, provider chain or metadata."""
    present = sorted(name for name in STATIC_ENV if name in os.environ)
    assert not present, present
    assert os.environ["AWS_CONFIG_FILE"] == os.devnull
    assert os.environ["AWS_SHARED_CREDENTIALS_FILE"] == os.devnull
    assert os.environ["AWS_EC2_METADATA_DISABLED"] == "true"
    import botocore.session

    # The complete default chain a fallback would use resolves nothing.
    assert botocore.session.get_session().get_credentials() is None
    return {"environment": "no AWS/S3 key variables", "botocore_default_chain": None}


def denied(fn):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - the exact class and message are recorded
        text = str(exc)
        assert any(s in text for s in ("AccessDenied", "Access Denied", "403", "Forbidden")) or (
            isinstance(exc, PermissionError)
        ), (type(exc).__name__, text[:500])
        return {"type": type(exc).__name__, "message": text[:300]}
    raise AssertionError("Storage operation outside the vended scope succeeded")


# Storage refusals of an expired or absent session; never a timeout or a read.
EXPIRED = ("ExpiredToken", "InvalidAccessKeyId", "InvalidToken", "AccessDenied", "Access Denied")


def refused(fn, markers, bound_s=60):
    """The call fails within the bound with a storage refusal; returns sanitized evidence."""
    started = time.monotonic()
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 - the exact class and message are recorded
        elapsed = time.monotonic() - started
        text = type(exc).__name__ + ": " + str(exc)
        # markers=None: any refusal counts (keyless responses carry no endpoint
        # either); the scrubbed provider chain already proved there is no fallback.
        assert (
            markers is None or isinstance(exc, PermissionError) or any(m in text for m in markers)
        ), text[:500]
        assert elapsed <= bound_s, ("unbounded failure", elapsed)
        return {"type": type(exc).__name__, "message": str(exc)[:300], "seconds": elapsed}
    raise AssertionError("Storage operation succeeded without a valid session")


def describe(table, forbidden):
    properties = table.io.properties
    missing = [key for key in TEMPORARY if not properties.get(key)]
    assert not missing, missing
    access = fingerprint(properties["s3.access-key-id"])
    assert access not in forbidden, "Client holds a static key"
    return {
        "fields": sorted(key for key in properties if key.startswith("s3.")),
        "access_key_fingerprint": access,
        "expires_at_ms": properties.get("s3.session-token-expires-at-ms"),
        "refresh_endpoint_present": "client.refresh-credentials-endpoint" in properties,
    }


def burst(request, connect):
    """Concurrent real load_table calls; catalogs are created before timing starts."""
    import queue
    from concurrent.futures import ThreadPoolExecutor

    pool_of = queue.Queue()
    for _ in range(request["concurrency"]):
        pool_of.put(connect(request["token"]))

    def load(_):
        catalog = pool_of.get()
        try:
            started = time.monotonic()
            try:
                properties = catalog.load_table(request["table"]).io.properties
            except Exception as exc:  # noqa: BLE001 - counted as a refused attempt
                return time.monotonic() - started, None, type(exc).__name__
            elapsed = time.monotonic() - started
            if all(properties.get(key) for key in TEMPORARY):
                access = fingerprint(properties["s3.access-key-id"])
                assert access not in request["forbidden_fingerprints"], "static key"
                return elapsed, access, None
            return elapsed, None, "keyless"
        finally:
            pool_of.put(catalog)

    started = time.monotonic()
    with ThreadPoolExecutor(max_workers=request["concurrency"]) as executor:
        outcomes = list(executor.map(load, range(request["attempts"])))
    duration = time.monotonic() - started
    sessions = [access for _, access, _ in outcomes if access]
    return {
        "attempts": len(outcomes),
        "success": len(sessions),
        "distinct_sessions": len(set(sessions)),
        "failures": sorted(error for _, _, error in outcomes if error),
        "latencies_s": sorted(elapsed for elapsed, _, _ in outcomes),
        "duration_s": duration,
    }


def main(request):
    evidence = {"static": no_static_credentials()}
    import pyarrow as pa
    from pyiceberg.catalog.rest import RestCatalog

    def connect(token):
        return RestCatalog(
            "phase-d1",
            **{
                "uri": request["uri"],
                "warehouse": request["warehouse"],
                "token": token,
                "ssl": {"cabundle": os.environ["AWS_CA_BUNDLE"]},
                "header.X-Iceberg-Access-Delegation": "vended-credentials",
                "py-io-impl": "pyiceberg.io.fsspec.FsspecFileIO",
            },
        )

    if request.get("mode") == "burst":
        evidence["burst"] = burst(request, connect)
        return evidence
    catalog = connect(request["token"])
    # The catalog config route must not have added a credential to every FileIO.
    assert not any(key in catalog.properties for key in TEMPORARY), "Credential in catalog config"
    table = catalog.load_table(request["table"])
    if request.get("expect_keyless"):
        # Protected table: metadata only. No temporary field may reach the FileIO.
        assert not any(key in table.io.properties for key in TEMPORARY), "protected credential"
        evidence["credential"] = None
    else:
        evidence["credential"] = describe(table, request["forbidden_fingerprints"])

    def rows():
        return sorted(table.refresh().scan().to_arrow().to_pylist(), key=lambda row: row["id"])

    for operation in request["operations"]:
        kind = operation["op"]
        if kind == "read":
            evidence.setdefault("reads", []).append(rows())
        elif kind == "read_retained":
            # No refresh: refresh() would load a new table and a new session.
            evidence.setdefault("retained_reads", []).append(
                sorted(table.scan().to_arrow().to_pylist(), key=lambda row: row["id"])
            )
        elif kind == "read_keyless_denied":
            evidence["keyless_read"] = refused(lambda: table.scan().to_arrow(), None, bound_s=180)
        elif kind == "wait_until_expired":
            expires = int(evidence["credential"]["expires_at_ms"]) / 1000
            time.sleep(max(0.0, expires + operation["after_s"] - time.time()))
            evidence["waited_past_expiry_s"] = time.time() - expires
        elif kind == "read_retained_expired":
            # The long job keeps its loaded table and FileIO; it never refreshes.
            location = table.metadata_location
            evidence["retained_expired"] = {
                "metadata_object": refused(
                    lambda: table.io.new_input(location).open().read(), EXPIRED
                ),
                "scan": refused(lambda: table.scan().to_arrow(), EXPIRED),
            }
        elif kind == "reload_read":
            # Only an explicit fresh load gets a new per-issue session.
            token_file = operation["token_file"]
            deadline = time.monotonic() + operation["wait_s"]
            while not os.path.exists(token_file) and time.monotonic() < deadline:
                time.sleep(1)
            with open(token_file) as stream:
                fresh = connect(stream.read().strip()).load_table(request["table"])
            described = describe(fresh, request["forbidden_fingerprints"])
            assert (
                described["access_key_fingerprint"]
                != evidence["credential"]["access_key_fingerprint"]
            ), "Expired session re-served"
            evidence["reloaded"] = {
                "credential": described,
                "rows": sorted(fresh.scan().to_arrow().to_pylist(), key=lambda row: row["id"]),
            }
        elif kind == "append":
            table.append(pa.Table.from_pylist(operation["rows"], schema=table.schema().as_arrow()))
            evidence.setdefault("appends", []).append(operation["rows"])
        elif kind == "append_denied":
            snapshot = table.refresh().current_snapshot().snapshot_id
            data = pa.Table.from_pylist(operation["rows"], schema=table.schema().as_arrow())
            evidence["append_denied"] = denied(lambda: table.append(data))
            assert table.refresh().current_snapshot().snapshot_id == snapshot
        elif kind == "read_object_denied":
            key = operation["location"]
            evidence.setdefault("read_denied", {})[operation["label"]] = denied(
                lambda: table.io.new_input(key).open().read()
            )
        elif kind == "write_object_denied":
            key = operation["location"]

            def write():
                with table.io.new_output(key).create(overwrite=True) as stream:
                    stream.write(b"phase-d1 denied")

            evidence.setdefault("write_denied", {})[operation["label"]] = denied(write)
        else:
            raise AssertionError("Unknown operation " + kind)
    return evidence


if __name__ == "__main__":
    assert __debug__, "Assertions must be enabled"
    print(json.dumps(main(json.load(sys.stdin))))

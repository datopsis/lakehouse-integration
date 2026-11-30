"""Real PyIceberg client for Phase D1, run in a scrubbed process with no static key.

Input (stdin JSON): uri, warehouse, token, table, operations and fingerprints of
keys this client must never hold. Output (stdout JSON): rows, outcomes and only
SHA-256 fingerprints of credential identifiers, never credential values.
"""

import hashlib
import json
import os
import sys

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


def main(request):
    evidence = {"static": no_static_credentials()}
    import pyarrow as pa
    from pyiceberg.catalog.rest import RestCatalog

    catalog = RestCatalog(
        "phase-d1",
        **{
            "uri": request["uri"],
            "warehouse": request["warehouse"],
            "token": request["token"],
            "ssl": {"cabundle": os.environ["AWS_CA_BUNDLE"]},
            "header.X-Iceberg-Access-Delegation": "vended-credentials",
            "py-io-impl": "pyiceberg.io.fsspec.FsspecFileIO",
        },
    )
    # The catalog config route must not have added a credential to every FileIO.
    assert not any(key in catalog.properties for key in TEMPORARY), "Credential in catalog config"
    table = catalog.load_table(request["table"])
    properties = table.io.properties
    missing = [key for key in TEMPORARY if not properties.get(key)]
    assert not missing, missing
    access = fingerprint(properties["s3.access-key-id"])
    assert access not in request["forbidden_fingerprints"], "Client holds a static key"
    evidence["credential"] = {
        "fields": sorted(key for key in properties if key.startswith("s3.")),
        "access_key_fingerprint": access,
        "expires_at_ms": properties.get("s3.session-token-expires-at-ms"),
        "refresh_endpoint_present": "client.refresh-credentials-endpoint" in properties,
    }

    def rows():
        return sorted(table.refresh().scan().to_arrow().to_pylist(), key=lambda row: row["id"])

    for operation in request["operations"]:
        kind = operation["op"]
        if kind == "read":
            evidence.setdefault("reads", []).append(rows())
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

"""Phase D1: real Lakekeeper STS vending through SeaweedFS, on branch-only pins.

Runs only in the on-demand phase-d1 profile of the T13 workflow (never on pull
requests). The authenticated T13 stack is reused unchanged, except that the
storage gateway additionally gets a non-admin Lakekeeper vendor identity, a
trusted role and its STS signing key, and Lakekeeper gets a separate STS
warehouse. Engines never receive a static key. The fixture's admin key is used
only by this supervisor for object ground truth.

Every case starts BLOCKED; a missing prerequisite leaves it BLOCKED, never PASS.
"""

import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import traceback
from unittest.mock import patch
from urllib.parse import urlsplit

from auth_fixture import ROOT, cleanup, load

WAREHOUSE = "phase-d"
PREFIX = "phase-d"
# A disjoint in-role prefix for the below-minimum validity warehouse only.
SHORT_PREFIX = "phase-d-short"
# Lakekeeper rejects overlapping storage profiles, and the T13 baseline
# warehouse owns the whole "warehouse" bucket: D1 gets its own bucket, and the
# baseline bucket (with its static-profile tables) is the "another bucket".
BUCKET = "d1-lake"
OTHER_BUCKET = "warehouse"
OTHER_KEY = "_fixture/ready"
VENDOR = "lakekeeper"
ROLE = "arn:aws:iam::000000000000:role/lakekeeper-vended"
LIFETIME = 900
# Lakekeeper's STS cache may serve a session for up to half its lifetime.
TEMPORARY = ("s3.access-key-id", "s3.secret-access-key", "s3.session-token")
MACHINES = ("d1-writer", "d1-reader", "d1-peer", "trino-catalog")
CASES = (
    "sts_profile",
    "inventory_routes",
    "lifetime",
    "D01_pyiceberg",
    "D01_trino",
    "D02",
    "D03",
    "D03b",
    "expiry",
)
# Reported, never attempted: no prerequisite exists at the pinned commits.
BLOCKED = {
    "D01_trino_write": (
        "The pinned datopsis-authz OPA endpoint permits only read operations "
        "(crates/authz-serve/src/opa.rs allowed(): AccessCatalog, Show*/Filter*, "
        "SelectFromColumns); INSERT/UPDATE/DELETE are denied for every user, so "
        "Trino cannot exercise a vended write credential. Not worked around."
    ),
    "D01_sail": (
        "Sail 0.7.3 qualification is slice D3. Sail sends vended-credentials but "
        "reads S3 only with static AWS_* environment keys; it is not given a "
        "broader key here and is not counted."
    ),
}
READ_ACTIONS = ["s3:GetObject", "s3:GetObjectVersion"]
WRITE_ACTIONS = [
    "s3:GetObject",
    "s3:GetObjectVersion",
    "s3:PutObject",
    "s3:DeleteObject",
    "s3:AbortMultipartUpload",
    "s3:ListMultipartUploadParts",
]


def vendor_identity(access, secret_key):
    """Lakekeeper's own key: warehouse-scoped, never Admin (Admin may self-assume)."""
    return {
        "name": VENDOR,
        "credentials": [{"accessKey": access, "secretKey": secret_key}],
        "actions": [f"{a}:{BUCKET}" for a in ("Read", "Write", "List", "Tagging")],
    }


def iam_document(signing_key):
    """The role ceiling is the Phase D warehouse prefix; the trust names only Lakekeeper."""
    return {
        "sts": {
            "issuer": "lakehouse-integration-phase-d1",
            "signingKey": signing_key,
            "tokenDuration": "1h",
            "maxSessionLength": "1h",
        },
        "policy": {"defaultEffect": "Deny", "storeType": "memory"},
        "policies": [
            {
                "name": "phase-d-tables",
                "document": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": WRITE_ACTIONS,
                            "Resource": [
                                f"arn:aws:s3:::{BUCKET}/{PREFIX}/*",
                                f"arn:aws:s3:::{BUCKET}/{SHORT_PREFIX}/*",
                            ],
                        },
                        {
                            "Effect": "Allow",
                            "Action": ["s3:ListBucket"],
                            "Resource": [f"arn:aws:s3:::{BUCKET}"],
                            "Condition": {
                                "StringLike": {"s3:prefix": [f"{PREFIX}/*", f"{SHORT_PREFIX}/*"]}
                            },
                        },
                        {
                            "Effect": "Allow",
                            "Action": ["s3:GetBucketLocation"],
                            "Resource": [f"arn:aws:s3:::{BUCKET}"],
                        },
                    ],
                },
            }
        ],
        "roles": [
            {
                "roleName": "lakekeeper-vended",
                "roleArn": ROLE,
                "trustPolicy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": f"arn:aws:iam::000000000000:user/{VENDOR}"},
                            "Action": ["sts:AssumeRole"],
                        }
                    ],
                },
                "attachedPolicies": ["phase-d-tables"],
            }
        ],
    }


def storage_profile(endpoint, validity, key_prefix=PREFIX):
    """docs/PHASE-D-PLAN.md section 2 profile, validated against Lakekeeper 0.13.9."""
    return {
        "type": "s3",
        "bucket": BUCKET,
        "key-prefix": key_prefix,
        "region": "local",
        "endpoint": endpoint,
        "path-style-access": True,
        "flavor": "s3-compat",
        "sts-enabled": True,
        "sts-endpoint": endpoint,
        "sts-role-arn": ROLE,
        "sts-token-validity-seconds": validity,
        "remote-signing-enabled": False,
    }


def fingerprint(value):
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def credential(body):
    """All three temporary fields, consistent in config and storage-credentials."""
    entries = body.get("storage-credentials") or []
    assert len(entries) == 1, [entry.get("prefix") for entry in entries]
    config = entries[0]["config"]
    missing = [key for key in TEMPORARY if not config.get(key)]
    assert not missing, missing
    # loadTable repeats the credential in config; the credentials endpoint
    # (LoadCredentialsResponse) has only storage-credentials.
    if "config" in body:
        for key in TEMPORARY:
            assert body["config"].get(key) == config[key], key
    return {
        "prefix": entries[0]["prefix"],
        "access": config["s3.access-key-id"],
        "secret": config["s3.secret-access-key"],
        "token": config["s3.session-token"],
        "expires_at_ms": int(config["s3.session-token-expires-at-ms"]),
        "fields": sorted(config),
        "refresh_endpoint": config.get("client.refresh-credentials-endpoint"),
    }


def has_credential(text):
    return any(key in text for key in TEMPORARY)


def object_key(location):
    parts = urlsplit(location)
    assert parts.scheme == "s3" and parts.netloc == BUCKET, location
    return parts.path.strip("/")


def session_policy(token):
    """Read the policy SeaweedFS bound into the (signed, not encrypted) session token."""
    parts = token.split(".")
    if len(parts) != 3:
        return {"decodable": False}
    payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    found = {}
    for name, value in payload.items():
        if isinstance(value, str) and value.lstrip().startswith("{"):
            try:
                value = json.loads(value)
            except ValueError:
                continue
        if isinstance(value, dict) and "Statement" in value:
            found[name] = value
    lifetime = None
    if isinstance(payload.get("exp"), int) and isinstance(payload.get("iat"), int):
        lifetime = payload["exp"] - payload["iat"]
    return {
        "decodable": True,
        "claim_names": sorted(payload),
        "policies": found,
        "token_lifetime_seconds": lifetime,
    }


def expected_policy(key, permissions):
    """Lakekeeper 0.13.9 get_sts_policy_string() for an s3-compat table location."""
    actions = {"read": READ_ACTIONS, "write": WRITE_ACTIONS}[permissions]
    bucket = f"arn:aws:s3:::{BUCKET}"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "TableAccess",
                "Effect": "Allow",
                "Action": actions,
                "Resource": f"{bucket}/{key}/*",
            },
            {
                "Sid": "ListBucketForFolder",
                "Effect": "Allow",
                "Action": "s3:ListBucket",
                "Resource": bucket,
                "Condition": {"StringLike": {"s3:prefix": f"{key}/*"}},
            },
            {
                "Sid": "GetBucketLocation",
                "Effect": "Allow",
                "Action": "s3:GetBucketLocation",
                "Resource": bucket,
            },
        ],
    }


def policy_scope(policy, key, other_keys):
    """Every resource/prefix names this table's key; none names another table."""
    text = json.dumps(policy)
    assert key + "/" in text, "Session policy does not name the table"
    for other in other_keys:
        assert other + "/" not in text, "Session policy names another table"
    assert '"s3:*"' not in text and '"*"' not in text, "Unscoped session policy"
    return True


def scrubbed_env(ca, home):
    """The PyIceberg process environment: CA and PATH only, no credential source."""
    return {
        "PATH": "/usr/bin:/bin",
        "HOME": str(home),
        "AWS_CA_BUNDLE": str(ca),
        "AWS_CONFIG_FILE": os.devnull,
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
        "AWS_EC2_METADATA_DISABLED": "true",
        "PYTHONNOUSERSITE": "1",
    }


def iceberg_properties(text):
    """Trino catalog: vending on, static S3 keys removed (not just unset in env)."""
    text = text.replace("warehouse=bakeoff", "warehouse=" + WAREHOUSE)
    text = text.replace("vended-credentials-enabled=false", "vended-credentials-enabled=true")
    lines = [
        line
        for line in text.splitlines()
        if not line.startswith(("s3.aws-access-key", "s3.aws-secret-key"))
    ]
    text = "\n".join(lines) + "\n"
    assert "vended-credentials-enabled=true" in text and "warehouse=" + WAREHOUSE in text
    assert "aws-access-key" not in text and "aws-secret-key" not in text
    assert "S3_ACCESS_KEY_ID" not in text and "S3_SECRET_ACCESS_KEY" not in text
    return text


def main(extension=None, storage_hook=None, suite=None):
    suite = suite or ("phase-d2" if extension else "phase-d1")
    common, s1 = load(suite)
    try:
        if extension is None:
            run_d1(common, s1)
        else:
            run_d1(common, s1, extension=extension, storage_hook=storage_hook, suite=suite)
    finally:
        cleanup(common)


def run_d1(common, s1, extension=None, storage_hook=None, suite=None):  # noqa: C901 - one linear qualification script
    import botocore.session
    import fixture
    import pyarrow as pa
    from botocore.config import Config
    from botocore.exceptions import ClientError
    from pyiceberg.catalog.rest import RestCatalog

    run, secret, write, decode = common.run, common.secret, common.write, common.decode
    suite = suite or ("phase-d2" if extension else "phase-d1")
    architecture = os.environ["INTEGRATION_ARCH"]
    pins = json.loads((ROOT / ("reports/" + suite + "-pins.json")).read_text())
    results = {
        "architecture": architecture,
        "run": os.environ["RUN_URL"],
        "pins": pins,
        "cases": {case: {"status": "blocked"} for case in CASES},
        "blocked": {name: {"status": "blocked", "reason": r} for name, r in BLOCKED.items()},
        "clients": {},
        "inventory": {},
    }

    def save():
        common.save("results.json", results)

    def record(name, fn, required=False, requires=()):
        from tls_evidence import observe

        fn = observe(common, name, fn)
        missing = [r for r in requires if results["cases"][r]["status"] != "pass"]
        if missing:
            results["cases"][name] = {
                "status": "blocked",
                "reason": "prerequisite not passed: " + ", ".join(missing),
            }
            save()
            print(name + ": blocked", flush=True)
            return None
        started = time.monotonic()
        try:
            results["cases"][name] = {"status": "pass", "evidence": fn()}
        except Exception as exc:
            results["cases"][name] = {
                "status": "fail",
                "error": str(exc)[:2000],
                "traceback": traceback.format_exc(),
            }
        results["cases"][name]["seconds"] = round(time.monotonic() - started, 2)
        save()
        print(name + ": " + results["cases"][name]["status"], flush=True)
        if required:
            assert results["cases"][name]["status"] == "pass", name
        return results["cases"][name].get("evidence")

    save()
    vendor_access, vendor_secret = secret(), secret()

    class D1Storage(fixture.Storage):
        """The T13 storage stack plus the reviewed STS shape; nothing else changes."""

        def start(self):
            original_write, original_container = fixture.write, fixture.container

            def d1_write(path, data):
                if path.name == "s3.json":
                    data = {
                        "identities": [
                            *data["identities"],
                            vendor_identity(vendor_access, vendor_secret),
                        ]
                    }
                    assert [i["name"] for i in data["identities"]] == ["fixture", VENDOR]
                elif path.name == "iam.json":
                    data = iam_document(data["sts"]["signingKey"])
                return original_write(path, data)

            def d1_container(name, image, *args, **kwargs):
                if name == "s3":
                    command = [
                        "-iam.readOnly=true" if item == "-iam.readOnly=false" else item
                        for item in args[0]
                    ]
                    assert (
                        "-iam.readOnly=true" in command
                        and "-iam.config=/secrets/iam.json" in command
                    )
                    args = (command, *args[1:])
                elif name == "volume":
                    # A second bucket is a second collection: give it volume
                    # slots (resource sizing only; no security setting changes).
                    assert "-max=4" in args[0], args[0]
                    args = ([("-max=8" if i == "-max=4" else i) for i in args[0]], *args[1:])
                return original_container(name, image, *args, **kwargs)

            with (
                patch.object(fixture, "write", d1_write),
                patch.object(fixture, "container", d1_container),
            ):
                evidence = super().start()
            if storage_hook:
                storage_hook(self, common)
            self.s3.create_bucket(Bucket=BUCKET)
            # Same wait the fixture uses for its first bucket: volume growth is async.
            common.wait(
                lambda: self.s3.put_object(
                    Bucket=BUCKET, Key="_outside/object", Body=b"outside the warehouse"
                )
            )
            return evidence

    original_config = s1.Rauthy.config_rauthy

    def config_rauthy(provider):
        value = original_config(provider)
        path = provider.path / "bootstrap/clients.json"
        clients = json.loads(path.read_text())
        clients += [{**clients[0], "id": name, "name": name} for name in MACHINES]
        write(path, clients)
        return value

    with (
        patch.object(s1.Rauthy, "config_rauthy", config_rauthy),
        patch.object(s1, "Storage", D1Storage),
    ):
        catalog, _, key = s1.setup(
            architecture,
            record,
            machine_principals=tuple("oidc~" + name for name in MACHINES),
            extra_catalog_audiences=MACHINES,
        )
    storage, provider = catalog.storage, catalog.provider
    admin = storage.s3

    def tok(name):
        """A fresh client-credentials token: fixture tokens live only 900 s."""
        return provider.token(name)

    def human():
        return secret(provider.human()["access_token"])

    alice_id = "oidc~" + decode(human())[1]["sub"]
    static = {fingerprint(storage.access), fingerprint(vendor_access)}

    def operator_headers():
        return {"Authorization": "Bearer " + tok("operator")}

    state = {}

    def s3_for(cred):
        return botocore.session.Session().create_client(
            "s3",
            endpoint_url=storage.endpoint,
            region_name="local",
            verify=str(storage.ca),
            aws_access_key_id=cred["access"],
            aws_secret_access_key=cred["secret"],
            aws_session_token=cred["token"],
            config=Config(
                s3={"addressing_style": "path"},
                retries={"max_attempts": 1},
                connect_timeout=5,
                read_timeout=15,
            ),
        )

    def denied(fn, codes=("AccessDenied",)):
        try:
            fn()
        except ClientError as exc:
            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
            code = exc.response["Error"].get("Code")
            assert status == 403 and code in codes, exc.response["Error"]
            return f"{status} {code}"
        raise AssertionError("Storage request outside the vended scope succeeded")

    head_codes = ("AccessDenied", "403", "Forbidden")

    def bucket_listing(s3):
        """Account-wide listing is refused, or filtered to nothing; never names buckets."""
        try:
            listed = s3.list_buckets()
        except ClientError as exc:
            status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
            code = exc.response["Error"].get("Code")
            assert status == 403 and code == "AccessDenied", exc.response["Error"]
            return f"{status} {code}"
        names = [bucket["Name"] for bucket in listed.get("Buckets", [])]
        assert not names, names
        return "200 with no buckets"

    def ground_truth():
        objects = {}
        for bucket in (BUCKET, OTHER_BUCKET):
            for page in admin.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                for item in page.get("Contents", []):
                    objects[bucket + "/" + item["Key"]] = item["ETag"]
        return objects

    def rest(token, table, delegation="vended-credentials", suffix=""):
        headers = {"Authorization": "Bearer " + token}
        if delegation is not None:
            headers["X-Iceberg-Access-Delegation"] = delegation
        return catalog.http.request(
            "GET",
            catalog.base
            + f"/catalog/v1/{state['warehouse_id']}/namespaces/d1/tables/{table}{suffix}",
            headers=headers,
        )

    def issue(token, table, suffix=""):
        before = time.time()
        response = rest(token, table, suffix=suffix)
        after = time.time()
        assert response.status_code == 200, (response.status_code, response.text[:500])
        body = response.json()
        cred = credential(body)
        for name in ("access", "secret", "token"):
            secret(cred[name])
        cred.update(
            before=before,
            after=after,
            fingerprint=fingerprint(cred["access"]),
            metadata_location=body.get("metadata-location"),
        )
        assert cred["fingerprint"] not in static, "Lakekeeper returned a static key"
        return cred

    def mutation(body):
        catalog.http.request(
            "POST",
            "https://cedar:8443/mutate",
            headers={"Authorization": "Bearer " + key},
            json=body,
        ).raise_for_status()

    def grant(subject, table, access):
        resource = {"kind": "Table", "id": state["ids"][table]}
        if access == "select":
            return s1.grant(
                catalog,
                key,
                "user:" + subject,
                "select",
                "lakekeeper_table:" + state["warehouse_id"] + "/" + resource["id"],
            )
        assert access == "owner"
        return mutation(
            {
                "op": "grant",
                "grant": {
                    "subject": {"kind": "User", "id": subject},
                    "resource": resource,
                    "access": "owner",
                },
                "remove": False,
            }
        )

    def vended_catalog(token, delegation="vended-credentials"):
        return RestCatalog(
            "phase-d1-supervisor",
            **{
                "uri": catalog.base + "/catalog",
                "warehouse": WAREHOUSE,
                "token": token,
                "ssl": {"cabundle": str(provider.ca)},
                "header.X-Iceberg-Access-Delegation": delegation,
                "py-io-impl": "pyiceberg.io.fsspec.FsspecFileIO",
            },
        )

    def client(token, table, operations):
        request = {
            "uri": catalog.base + "/catalog",
            "warehouse": WAREHOUSE,
            "token": token,
            "table": "d1." + table,
            "operations": operations,
            "forbidden_fingerprints": sorted(static),
        }
        with tempfile.TemporaryDirectory() as home:
            completed = subprocess.run(
                [sys.executable, "-I", str(ROOT / "integration/phase_d1_client.py")],
                input=json.dumps(request),
                capture_output=True,
                text=True,
                env=scrubbed_env(provider.ca, home),
                timeout=600,
            )
        if completed.returncode:
            raise RuntimeError(common.clean(completed.stderr[-4000:]))
        return json.loads(completed.stdout)

    # ---------------------------------------------------------------- profile
    def sts_profile():
        sts = botocore.session.Session().create_client(
            "sts",
            endpoint_url=storage.endpoint,
            region_name="local",
            verify=str(storage.ca),
            aws_access_key_id=vendor_access,
            aws_secret_access_key=vendor_secret,
            # botocore refuses DurationSeconds < 900 client-side; the server's
            # own enforcement is what is under test, so send it.
            config=Config(parameter_validation=False, retries={"max_attempts": 1}),
        )
        durations = {}
        for seconds in (899, 900, 3601):
            started = time.time()
            try:
                answer = sts.assume_role(
                    RoleArn=ROLE, RoleSessionName="d1-duration", DurationSeconds=seconds
                )["Credentials"]
            except ClientError as exc:
                durations[seconds] = {"refused": exc.response["Error"]}
                continue
            for field in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
                secret(answer[field])
            durations[seconds] = {"returned_seconds": answer["Expiration"].timestamp() - started}
        assert "refused" in durations[899], "SeaweedFS issued a session below 900 s"
        assert abs(durations[900]["returned_seconds"] - LIFETIME) < 10, durations[900]
        assert "refused" in durations[3601] or durations[3601]["returned_seconds"] <= 3600 + 5
        # The vendor identity must not create or assume without the role.
        no_role = None
        try:
            sts.assume_role(
                RoleArn="arn:aws:iam::000000000000:role/missing",
                RoleSessionName="d1-missing",
                DurationSeconds=900,
            )
        except ClientError as exc:
            no_role = exc.response["Error"]
        assert no_role, "A missing role was assumed"
        # Identical profiles except validity and a disjoint in-role prefix:
        # Lakekeeper validates vending at creation, so below-minimum fails here.
        short = catalog.http.request(
            "POST",
            catalog.base + "/management/v1/warehouse",
            headers=operator_headers(),
            json={
                "warehouse-name": "phase-d-short",
                "storage-profile": storage_profile(storage.endpoint, 899, SHORT_PREFIX),
                "storage-credential": {
                    "type": "s3",
                    "credential-type": "access-key",
                    "aws-access-key-id": vendor_access,
                    "aws-secret-access-key": vendor_secret,
                },
            },
        )
        assert short.status_code >= 400, short.status_code
        # It must fail for its validity, not for an unrelated profile conflict.
        assert "Overlap" not in short.text, short.text[:600]
        assert vendor_secret not in short.text
        body = catalog.http.json(
            "POST",
            catalog.base + "/management/v1/warehouse",
            headers=operator_headers(),
            statuses=(200, 201),
            json={
                "warehouse-name": WAREHOUSE,
                "storage-profile": storage_profile(storage.endpoint, LIFETIME),
                "storage-credential": {
                    "type": "s3",
                    "credential-type": "access-key",
                    "aws-access-key-id": vendor_access,
                    "aws-secret-access-key": vendor_secret,
                },
            },
        )
        state["warehouse_id"] = body["warehouse-id"]
        described = catalog.http.request(
            "GET",
            catalog.base + "/management/v1/warehouse/" + state["warehouse_id"],
            headers=operator_headers(),
        )
        assert described.status_code == 200, described.status_code
        assert vendor_secret not in described.text and vendor_access not in described.text
        profile = described.json()["storage-profile"]
        for name, value in storage_profile(storage.endpoint, LIFETIME).items():
            if name not in ("endpoint", "sts-endpoint"):
                assert profile.get(name) == value, (name, profile.get(name))
        assert profile.get("sts-session-policy-principal") in (None, False), profile
        return {
            "profile_as_stored": profile,
            "direct_sts_durations": durations,
            "missing_role": no_role,
            "lakekeeper_899_warehouse": {"status": short.status_code, "body": short.text[:600]},
            "management_get_has_no_vendor_key": True,
        }

    record("sts_profile", sts_profile, requires=())

    # ------------------------------------------------------------- seed data
    def seed():
        writer = vended_catalog(tok("operator"))
        writer.create_namespace("d1")
        schema = pa.schema([pa.field("id", pa.int64())])
        ids, keys = {}, {}
        for name, rows in (("a", [1, 2]), ("b", [100])):
            table = writer.create_table("d1." + name, schema=schema)
            table.append(pa.Table.from_pylist([{"id": v} for v in rows], schema=schema))
            ids[name] = str(table.metadata.table_uuid)
            keys[name] = object_key(table.metadata.location)
        # No credential is requested for c, e or f at creation, so the first
        # issuance on each is a cache miss whose order the tests control.
        for name in ("c", "e", "f"):
            empty = vended_catalog(tok("operator"), "client-managed").create_table(
                "d1." + name, schema=schema
            )
            ids[name] = str(empty.metadata.table_uuid)
            keys[name] = object_key(empty.metadata.location)
        assert len(set(keys.values())) == 5
        state.update(ids=ids, keys=keys)
        grant("oidc~d1-writer", "a", "owner")
        for name in ("e", "f"):
            grant("oidc~d1-writer", name, "owner")
            grant("oidc~d1-reader", name, "select")
        for subject in ("oidc~d1-reader", "oidc~d1-peer", "oidc~trino-catalog", alice_id):
            grant(subject, "a", "select")
            grant(subject, "c", "select")
        mutation(
            {
                "op": "bind_trino",
                "name": ["iceberg", "d1", "a"],
                "binding": {"resource": {"kind": "Table", "id": ids["a"]}},
            }
        )
        # Admin-only ground-truth objects around table A's prefix.
        a, b = keys["a"], keys["b"]
        ns = a.rsplit("/", 1)[0]
        state["look_alike"] = {
            "sibling_dash": a + "-sibling/object",
            "sibling_suffix": a + "x/object",
            "namespace_parent": ns + "/parent-object",
            "warehouse_root": PREFIX + "/root-object",
            "outside_warehouse": "_outside/object",
        }
        for label, object_name in state["look_alike"].items():
            if label != "outside_warehouse":
                admin.put_object(Bucket=BUCKET, Key=object_name, Body=label.encode())
        admin.put_object(Bucket=BUCKET, Key=a + "/d1-ground/keep", Body=b"keep")
        admin.put_object(Bucket=BUCKET, Key=b + "/d1-ground/keep", Body=b"keep-b")
        for name in ("a", "b"):
            upload = admin.create_multipart_upload(Bucket=BUCKET, Key=keys[name] + "/d1-ground/mpu")
            part = admin.upload_part(
                Bucket=BUCKET,
                Key=keys[name] + "/d1-ground/mpu",
                UploadId=upload["UploadId"],
                PartNumber=1,
                Body=b"part-one",
            )
            state["upload_" + name] = (upload["UploadId"], part["ETag"])
        return {"tables": keys, "ids": ids}

    record("seed_phase_d", seed, requires=("sts_profile",))
    if extension:
        extension(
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
            {
                "type": "s3",
                "credential-type": "access-key",
                "aws-access-key-id": vendor_access,
                "aws-secret-access-key": vendor_secret,
            },
        )
        return

    # --------------------------------------------------- inventory (runtime)
    def inventory_routes():
        evidence = {}
        config = catalog.http.request(
            "GET",
            catalog.base + "/catalog/v1/config?warehouse=" + WAREHOUSE,
            headers={"Authorization": "Bearer " + tok("d1-reader")},
        )
        assert config.status_code == 200 and not has_credential(config.text), config.status_code
        evidence["config"] = "no credential"
        managed = rest(tok("d1-reader"), "a", "client-managed")
        assert managed.status_code == 200 and not has_credential(managed.text)
        evidence["load_client_managed"] = "no credential"
        default = rest(tok("d1-reader"), "a", None)
        assert default.status_code == 200
        evidence["load_without_delegation_header"] = (
            "credential" if has_credential(default.text) else "no credential"
        )
        if has_credential(default.text):
            for name in ("access", "secret", "token"):
                secret(credential(default.json())[name])
        signing = rest(tok("d1-reader"), "a", "remote-signing")
        assert signing.status_code == 200
        assert not any(
            name in signing.text
            for name in ("s3.remote-signing-enabled", "s3.signer.uri", '"signer.uri"')
        )
        evidence["load_remote_signing_requested"] = (
            "vended credential instead" if has_credential(signing.text) else "no credential"
        )
        if has_credential(signing.text):
            for name in ("access", "secret", "token"):
                secret(credential(signing.json())[name])
        refreshed = issue(tok("d1-reader"), "a", suffix="/credentials")
        evidence["credentials_endpoint"] = {
            "fields": refreshed["fields"],
            "prefix": refreshed["prefix"],
        }
        loaded = issue(tok("d1-reader"), "a")
        evidence["load_vended"] = {
            "fields": loaded["fields"],
            "refresh_endpoint_present": bool(loaded["refresh_endpoint"]),
            "same_session_as_credentials_endpoint": loaded["fingerprint"]
            == refreshed["fingerprint"],
        }
        writer = issue(tok("d1-writer"), "a")
        operator_cred = issue(tok("operator"), "a")
        evidence["stc_cache"] = {
            "writer_and_operator_share_session": writer["fingerprint"]
            == operator_cred["fingerprint"],
            "reader_and_writer_share_session": writer["fingerprint"] == loaded["fingerprint"],
        }
        for table in ("b",):
            response = rest(tok("d1-reader"), table)
            assert response.status_code in (403, 404), response.status_code
            assert not has_credential(response.text)
            evidence["ungranted_table"] = response.status_code
        response = rest(tok("d1-reader"), "b", suffix="/credentials")
        assert response.status_code in (403, 404) and not has_credential(response.text)
        evidence["ungranted_credentials_endpoint"] = response.status_code
        created = catalog.http.request(
            "POST",
            catalog.base + f"/catalog/v1/{state['warehouse_id']}/namespaces/d1/tables",
            headers={**operator_headers(), "X-Iceberg-Access-Delegation": "client-managed"},
            json={
                "name": "probe_managed",
                "schema": {
                    "type": "struct",
                    "schema-id": 0,
                    "fields": [{"id": 1, "name": "id", "required": False, "type": "long"}],
                },
            },
        )
        assert created.status_code == 200, created.status_code
        evidence["create_client_managed"] = (
            "credential" if has_credential(created.text) else "no credential"
        )
        vended = catalog.http.request(
            "POST",
            catalog.base + f"/catalog/v1/{state['warehouse_id']}/namespaces/d1/tables",
            headers={**operator_headers(), "X-Iceberg-Access-Delegation": "vended-credentials"},
            json={
                "name": "probe_vended",
                "schema": {
                    "type": "struct",
                    "schema-id": 0,
                    "fields": [{"id": 1, "name": "id", "required": False, "type": "long"}],
                },
            },
        )
        assert vended.status_code == 200, vended.status_code
        evidence["create_vended"] = "credential" if has_credential(vended.text) else "none"
        if has_credential(vended.text):
            created_cred = credential(vended.json())
            for name in ("access", "secret", "token"):
                secret(created_cred[name])
            evidence["create_vended_policy"] = session_policy(created_cred["token"])
        state["writer"] = writer
        return evidence

    record("inventory_routes", inventory_routes, requires=("seed_phase_d",))

    # ------------------------------------------------------- lifetime (c)
    def lifetime():
        first = issue(tok("d1-reader"), "c")
        state["expiring"] = first
        remaining = first["expires_at_ms"] / 1000 - first["after"]
        upper = first["expires_at_ms"] / 1000 - first["before"]
        assert LIFETIME - 15 <= remaining and upper <= LIFETIME + 5, (remaining, upper)
        peer = issue(tok("d1-peer"), "c")
        policy = session_policy(first["token"])
        evidence = {
            "first_issue_remaining_seconds": round(remaining, 1),
            "token": {
                k: policy[k]
                for k in ("decodable", "claim_names", "token_lifetime_seconds")
                if k in policy
            },
            "second_principal_same_session": peer["fingerprint"] == first["fingerprint"],
            "second_principal_remaining_seconds": round(
                peer["expires_at_ms"] / 1000 - peer["after"], 1
            ),
        }
        if policy.get("token_lifetime_seconds") is not None:
            assert policy["token_lifetime_seconds"] <= LIFETIME, policy
        s3 = s3_for(first)
        assert s3.get_object(Bucket=BUCKET, Key=object_key(first["metadata_location"]))[
            "Body"
        ].read()
        return evidence

    record("lifetime", lifetime, requires=("seed_phase_d",))

    # ---------------------------------------------------------- policy shape
    def check_policy(cred, table, permissions):
        observed = session_policy(cred["token"])
        others = [k for name, k in state["keys"].items() if name != table]
        evidence = {"expected": expected_policy(state["keys"][table], permissions)}
        if observed.get("policies"):
            for value in observed["policies"].values():
                policy_scope(value, state["keys"][table], others)
            evidence["bound_in_token"] = observed["policies"]
        else:
            evidence["bound_in_token"] = "not visible in token claims " + str(
                observed.get("claim_names")
            )
        return evidence

    # -------------------------------------------------------- D01 PyIceberg
    def d01_pyiceberg():
        writer = client(
            tok("d1-writer"),
            "a",
            [{"op": "read"}, {"op": "append", "rows": [{"id": 3}]}, {"op": "read"}],
        )
        assert writer["reads"] == [[{"id": 1}, {"id": 2}], [{"id": 1}, {"id": 2}, {"id": 3}]]
        harness = issue(tok("d1-writer"), "a")
        assert writer["credential"]["access_key_fingerprint"] == harness["fingerprint"], (
            "Client did not use the Lakekeeper-issued session"
        )
        fresh = vended_catalog(tok("operator")).load_table("d1.a").scan().to_arrow().to_pylist()
        assert sorted(row["id"] for row in fresh) == [1, 2, 3]
        results["clients"]["pyiceberg"] = {
            "version": "0.12.0 FsspecFileIO",
            "D01": "read+append with vended credential only",
        }
        return {
            "client": writer,
            "policy": check_policy(harness, "a", "write"),
            "ground_truth_rows": [1, 2, 3],
        }

    record("D01_pyiceberg", d01_pyiceberg, requires=("inventory_routes",))

    # ------------------------------------------------------------------ D02
    def d02():
        keys, look = state["keys"], state["look_alike"]
        a, b = keys["a"], keys["b"]
        cred = issue(tok("d1-writer"), "a")
        s3 = s3_for(cred)
        before = ground_truth()
        b_metadata = object_key(
            vended_catalog(tok("operator")).load_table("d1.b").metadata_location
        )
        b_upload, _ = state["upload_b"]
        evidence = {"table_b": {}, "look_alike": {}, "other_bucket": {}, "listing": {}}
        evidence["table_b"] = {
            "get": denied(lambda: s3.get_object(Bucket=BUCKET, Key=b_metadata)),
            "head": denied(lambda: s3.head_object(Bucket=BUCKET, Key=b_metadata), head_codes),
            "put": denied(lambda: s3.put_object(Bucket=BUCKET, Key=b + "/d1-x", Body=b"x")),
            "delete": denied(lambda: s3.delete_object(Bucket=BUCKET, Key=b + "/d1-ground/keep")),
            "copy_b_to_a": denied(
                lambda: s3.copy_object(
                    Bucket=BUCKET,
                    Key=a + "/d1-copied",
                    CopySource={"Bucket": BUCKET, "Key": b_metadata},
                )
            ),
            "copy_a_to_b": denied(
                lambda: s3.copy_object(
                    Bucket=BUCKET,
                    Key=b + "/d1-copied",
                    CopySource={"Bucket": BUCKET, "Key": a + "/d1-ground/keep"},
                )
            ),
            "multipart_initiate": denied(
                lambda: s3.create_multipart_upload(Bucket=BUCKET, Key=b + "/d1-mpu")
            ),
            "upload_part": denied(
                lambda: s3.upload_part(
                    Bucket=BUCKET,
                    Key=b + "/d1-ground/mpu",
                    UploadId=b_upload,
                    PartNumber=2,
                    Body=b"x",
                )
            ),
        }
        for label, name in look.items():
            evidence["look_alike"][label] = {
                "get": denied(lambda: s3.get_object(Bucket=BUCKET, Key=name)),
                "put": denied(lambda: s3.put_object(Bucket=BUCKET, Key=name, Body=b"x")),
                "delete": denied(lambda: s3.delete_object(Bucket=BUCKET, Key=name)),
            }
        evidence["other_bucket"] = {
            "get": denied(lambda: s3.get_object(Bucket=OTHER_BUCKET, Key=OTHER_KEY)),
            "put": denied(lambda: s3.put_object(Bucket=OTHER_BUCKET, Key="d1-x", Body=b"x")),
            "list": denied(lambda: s3.list_objects_v2(Bucket=OTHER_BUCKET)),
        }
        evidence["listing"] = {
            "list_buckets": bucket_listing(s3),
            "whole_bucket": denied(lambda: s3.list_objects_v2(Bucket=BUCKET)),
            "warehouse_prefix": denied(
                lambda: s3.list_objects_v2(Bucket=BUCKET, Prefix=PREFIX + "/")
            ),
            "table_b_prefix": denied(lambda: s3.list_objects_v2(Bucket=BUCKET, Prefix=b + "/")),
            "sibling_prefix": denied(
                lambda: s3.list_objects_v2(Bucket=BUCKET, Prefix=a + "-sibling/")
            ),
            "no_slash_prefix": denied(lambda: s3.list_objects_v2(Bucket=BUCKET, Prefix=a)),
        }
        own = s3.list_objects_v2(Bucket=BUCKET, Prefix=a + "/")
        own_keys = [item["Key"] for item in own.get("Contents", [])]
        assert own_keys and all(k.startswith(a + "/") for k in own_keys), own_keys
        assert ground_truth() == before, "Denied requests changed objects"
        # The same credential performs its permitted operations inside table A.
        probe = a + "/d1-probe/object"
        s3.put_object(Bucket=BUCKET, Key=probe, Body=b"probe")
        assert s3.get_object(Bucket=BUCKET, Key=probe)["Body"].read() == b"probe"
        s3.copy_object(
            Bucket=BUCKET, Key=probe + "-copy", CopySource={"Bucket": BUCKET, "Key": probe}
        )
        upload = s3.create_multipart_upload(Bucket=BUCKET, Key=probe + "-mpu")
        part = s3.upload_part(
            Bucket=BUCKET, Key=probe + "-mpu", UploadId=upload["UploadId"], PartNumber=1, Body=b"m"
        )
        s3.complete_multipart_upload(
            Bucket=BUCKET,
            Key=probe + "-mpu",
            UploadId=upload["UploadId"],
            MultipartUpload={"Parts": [{"ETag": part["ETag"], "PartNumber": 1}]},
        )
        for name in (probe, probe + "-copy", probe + "-mpu"):
            s3.delete_object(Bucket=BUCKET, Key=name)
        # Only the probe prefix inside table A may differ (empty-directory markers).
        after = {k: v for k, v in ground_truth().items() if "/d1-probe/" not in k}
        assert after == before, "Permitted probes were not cleaned exactly"
        evidence["table_a_permitted"] = ["list", "put", "get", "copy", "multipart", "delete"]
        evidence["table_a_listing_keys"] = len(own_keys)
        pyiceberg = client(
            tok("d1-writer"),
            "a",
            [
                {
                    "op": "read_object_denied",
                    "label": "table_b_metadata",
                    "location": f"s3://{BUCKET}/{b_metadata}",
                },
                {
                    "op": "read_object_denied",
                    "label": "sibling_dash",
                    "location": f"s3://{BUCKET}/{look['sibling_dash']}",
                },
                {
                    "op": "read_object_denied",
                    "label": "other_bucket",
                    "location": f"s3://{OTHER_BUCKET}/{OTHER_KEY}",
                },
                {
                    "op": "write_object_denied",
                    "label": "table_b",
                    "location": f"s3://{BUCKET}/{b}/d1-pyiceberg",
                },
                {
                    "op": "write_object_denied",
                    "label": "sibling_suffix",
                    "location": f"s3://{BUCKET}/{a}x/d1-pyiceberg",
                },
            ],
        )
        assert ground_truth() == before, "PyIceberg denials changed objects"
        evidence["pyiceberg"] = pyiceberg
        evidence["ground_truth_objects"] = len(before)
        return evidence

    record("D02", d02, requires=("D01_pyiceberg",))

    # ------------------------------------------------------------------ D03
    def d03():
        a = state["keys"]["a"]
        cred = issue(tok("d1-reader"), "a")
        s3 = s3_for(cred)
        upload, part_etag = state["upload_a"]
        keep = a + "/d1-ground/keep"
        before = ground_truth()
        assert s3.get_object(Bucket=BUCKET, Key=keep)["Body"].read() == b"keep"
        s3.head_object(Bucket=BUCKET, Key=keep)
        listed = s3.list_objects_v2(Bucket=BUCKET, Prefix=a + "/")
        assert listed.get("KeyCount", 0) > 0
        evidence = {
            "reads": ["get", "head", "list_table_prefix"],
            "put_new": denied(lambda: s3.put_object(Bucket=BUCKET, Key=a + "/d1-new", Body=b"x")),
            "put_overwrite": denied(lambda: s3.put_object(Bucket=BUCKET, Key=keep, Body=b"x")),
            "delete": denied(lambda: s3.delete_object(Bucket=BUCKET, Key=keep)),
            "copy_within_table": denied(
                lambda: s3.copy_object(
                    Bucket=BUCKET, Key=a + "/d1-copy", CopySource={"Bucket": BUCKET, "Key": keep}
                )
            ),
            "multipart_initiate": denied(
                lambda: s3.create_multipart_upload(Bucket=BUCKET, Key=a + "/d1-reader-mpu")
            ),
            "upload_part": denied(
                lambda: s3.upload_part(
                    Bucket=BUCKET,
                    Key=a + "/d1-ground/mpu",
                    UploadId=upload,
                    PartNumber=2,
                    Body=b"x",
                )
            ),
            "complete_multipart": denied(
                lambda: s3.complete_multipart_upload(
                    Bucket=BUCKET,
                    Key=a + "/d1-ground/mpu",
                    UploadId=upload,
                    MultipartUpload={"Parts": [{"ETag": part_etag, "PartNumber": 1}]},
                )
            ),
            "abort_multipart": denied(
                lambda: s3.abort_multipart_upload(
                    Bucket=BUCKET, Key=a + "/d1-ground/mpu", UploadId=upload
                )
            ),
            "list_parts": denied(
                lambda: s3.list_parts(Bucket=BUCKET, Key=a + "/d1-ground/mpu", UploadId=upload)
            ),
        }
        assert ground_truth() == before, "Read-only denials changed objects"
        parts = admin.list_parts(Bucket=BUCKET, Key=a + "/d1-ground/mpu", UploadId=upload)
        assert [p["PartNumber"] for p in parts.get("Parts", [])] == [1], parts.get("Parts")
        pyiceberg = client(
            tok("d1-reader"),
            "a",
            [
                {"op": "read"},
                {"op": "append_denied", "rows": [{"id": 4}]},
                {"op": "read"},
            ],
        )
        assert pyiceberg["reads"] == [[{"id": v} for v in (1, 2, 3)]] * 2, pyiceberg["reads"]
        assert pyiceberg["credential"]["access_key_fingerprint"] == cred["fingerprint"]
        assert pyiceberg["credential"]["access_key_fingerprint"] != state["writer"]["fingerprint"]
        assert ground_truth() == before, "Denied PyIceberg append changed objects"
        evidence["pyiceberg"] = pyiceberg
        evidence["policy"] = check_policy(cred, "a", "read")
        results["clients"].setdefault("pyiceberg", {})["D03"] = "reads pass, append denied"
        return evidence

    record("D03", d03, requires=("D01_pyiceberg",))

    # ----------------------------------------------------------------- D03b
    def write_denied(s3, prefix):
        """A read-only session cannot change objects; reads still work."""
        before = ground_truth()
        probe = prefix + "/d1-scope/probe"
        denials = {
            "put": denied(lambda: s3.put_object(Bucket=BUCKET, Key=probe, Body=b"x")),
            "delete": denied(
                lambda: s3.delete_object(Bucket=BUCKET, Key=prefix + "/d1-scope/keep")
            ),
            "copy": denied(
                lambda: s3.copy_object(
                    Bucket=BUCKET,
                    Key=probe + "-copy",
                    CopySource={"Bucket": BUCKET, "Key": prefix + "/d1-scope/keep"},
                )
            ),
            "multipart_initiate": denied(
                lambda: s3.create_multipart_upload(Bucket=BUCKET, Key=probe + "-mpu")
            ),
        }
        assert s3.get_object(Bucket=BUCKET, Key=prefix + "/d1-scope/keep")["Body"].read() == b"keep"
        assert ground_truth() == before, "Read-only scope changed objects"
        return denials

    def writes_work(s3, prefix):
        probe = prefix + "/d1-scope/writer"
        s3.put_object(Bucket=BUCKET, Key=probe, Body=b"w")
        assert s3.get_object(Bucket=BUCKET, Key=probe)["Body"].read() == b"w"
        s3.delete_object(Bucket=BUCKET, Key=probe)
        return ["put", "get", "delete"]

    def scope_actions(cred):
        policies = session_policy(cred["token"]).get("policies") or {}
        return sorted(
            {
                action
                for policy in policies.values()
                for statement in policy.get("Statement", [])
                for action in (
                    [statement["Action"]]
                    if isinstance(statement.get("Action"), str)
                    else statement.get("Action", [])
                )
            }
        )

    def d03b():
        """Cached sessions never cross operation scope, in either issuance order."""
        evidence = {}
        for table, order in (("e", ("d1-writer", "d1-reader")), ("f", ("d1-reader", "d1-writer"))):
            prefix = state["keys"][table]
            admin.put_object(Bucket=BUCKET, Key=prefix + "/d1-scope/keep", Body=b"keep")
            issued, steps = {}, {}
            for principal in order:
                cred = issue(tok(principal), table)
                issued[principal] = cred
                s3 = s3_for(cred)
                if principal == "d1-writer":
                    steps["writer"] = writes_work(s3, prefix)
                else:
                    steps["reader"] = write_denied(s3, prefix)
            writer, reader = issued["d1-writer"], issued["d1-reader"]
            assert reader["fingerprint"] != writer["fingerprint"], (
                "Read-only principal received a write-capable session"
            )
            # The reader's session still refuses writes after the writer's issuance,
            # and a fresh load and the credentials endpoint return read-only scope.
            steps["reader_after"] = write_denied(s3_for(reader), prefix)
            again = issue(tok("d1-reader"), table)
            endpoint = issue(tok("d1-reader"), table, suffix="/credentials")
            for cred in (again, endpoint):
                assert cred["fingerprint"] != writer["fingerprint"]
                write_denied(s3_for(cred), prefix)
            reader_actions, writer_actions = scope_actions(reader), scope_actions(writer)
            if reader_actions:
                assert "s3:PutObject" not in reader_actions, reader_actions
                assert "s3:DeleteObject" not in reader_actions, reader_actions
            evidence[table] = {
                "order": list(order),
                "distinct_sessions": True,
                "reader_reload_same_session": again["fingerprint"] == reader["fingerprint"],
                "steps": steps,
                "reader_session_policy_actions": reader_actions,
                "writer_session_policy_actions": writer_actions,
            }
        return evidence

    record("D03b", d03b, requires=("seed_phase_d",))

    # ------------------------------------------------------------ D01 Trino
    def d01_trino():
        import auth_trino

        original_write, original_container = auth_trino.write, auth_trino.container

        def trino_write(path, data):
            if str(path).endswith("catalog/iceberg.properties"):
                data = iceberg_properties(data)
            return original_write(path, data)

        def trino_container(name, image, *args, **kwargs):
            env = dict(kwargs.get("env") or {})
            if name != "trino":
                assert name == "trino-proxy" and env == {"NGINX_CRYPTO_PROFILE": "hybrid-pq"}
                return original_container(name, image, *args, **kwargs)
            env.pop("S3_ACCESS_KEY_ID")
            env.pop("S3_SECRET_ACCESS_KEY")
            assert set(env) == {"IDP_CLIENT_SECRET", "TRINO_UBI_INGRESS"}, sorted(env)
            assert env["TRINO_UBI_INGRESS"] == "loopback-proxy"
            kwargs["env"] = env
            return original_container(name, image, *args, **kwargs)

        alice = human()
        with (
            patch.object(auth_trino, "write", trino_write),
            patch.object(auth_trino, "container", trino_container),
        ):
            sql, tls = auth_trino.start(
                catalog, run("sudo", "cat", common.WORK / "trino-key").strip(), {alice_id: alice}
            )
        inspected = json.loads(run("docker", "inspect", "trino"))[0]
        names = sorted(item.split("=", 1)[0] for item in inspected["Config"]["Env"])
        assert not any(n.startswith(("AWS_", "S3_")) for n in names), names
        properties = run("sudo", "cat", common.WORK / "trino-s2-batch/catalog/iceberg.properties")
        iceberg_properties(properties)  # re-asserts vending on, no static key lines
        networks = sorted(inspected["NetworkSettings"]["Networks"])
        rows = sql(alice_id, "SELECT id FROM iceberg.d1.a ORDER BY id")
        assert rows == {"rows": [[1], [2], [3]]}, rows
        results["clients"]["trino"] = {
            "version": tls.get("version"),
            "D01": "read with vended credential only; writes BLOCKED (see blocked)",
        }
        return {
            "rows": rows,
            "env_names": names,
            "static_keys_in_catalog": False,
            "vended_credentials_enabled": True,
            "networks": networks,
            "trino": tls,
        }

    record("D01_trino", d01_trino, requires=("D01_pyiceberg",))

    # ---------------------------------------------------------------- expiry
    def expiry():
        first = state["expiring"]
        s3 = s3_for(first)
        metadata = object_key(first["metadata_location"])
        expires = first["expires_at_ms"] / 1000
        delay = expires - 60 - time.time()
        if delay > 0:
            time.sleep(delay)
        assert time.time() < expires - 30, "Missed the pre-expiry window"
        assert s3.get_object(Bucket=BUCKET, Key=metadata)["Body"].read()
        before = time.time()
        time.sleep(max(0.0, expires + 15 - time.time()))
        refused = denied(
            lambda: s3.get_object(Bucket=BUCKET, Key=metadata),
            ("InvalidAccessKeyId", "ExpiredToken", "AccessDenied", "InvalidToken"),
        )
        control = issue(tok("d1-reader"), "c")
        assert control["fingerprint"] != first["fingerprint"], "Expired session re-served"
        assert s3_for(control).get_object(Bucket=BUCKET, Key=metadata)["Body"].read()
        return {
            "works_seconds_before_expiry": round(expires - before, 1),
            "refused_seconds_after_expiry": 15,
            "refusal": refused,
            "fresh_control": "new session works",
        }

    record("expiry", expiry, requires=("lifetime",))
    state.pop("writer", None)
    results["summary"] = {name: results["cases"][name]["status"] for name in CASES} | {
        name: "blocked" for name in BLOCKED
    }
    save()
    assert all(results["cases"][c]["status"] == "pass" for c in CASES), (
        "Phase D1 incomplete; see sanitized evidence"
    )


if __name__ == "__main__":
    assert __debug__, "Assertions must be enabled"
    main()

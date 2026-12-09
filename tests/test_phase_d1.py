"""Phase D1 branch-only pins, profile placement and pure vending contracts."""

import base64
import json
import os
import sys
import types
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integration"))
import phase_d1  # noqa: E402
import phase_d1_client  # noqa: E402
import phase_d_build  # noqa: E402

MAIN = json.loads((ROOT / "images.lock.json").read_text())


def token(claims):
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")

    return part({"alg": "HS256", "typ": "JWT"}) + "." + part(claims) + ".signature"


class BranchOnlyPins(unittest.TestCase):
    def override(self, value):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "pins.json"
        path.write_text(json.dumps(value))
        return path

    def test_checked_in_override_is_storage_only_and_differs_from_main(self):
        value = phase_d_build.overrides()
        self.assertEqual(set(value), {"seaweedfs-ubi"})
        self.assertNotEqual(value["seaweedfs-ubi"], MAIN["seaweedfs-ubi"])
        # images.lock.json still carries all eight reviewed main pins.
        self.assertEqual(len(MAIN), 8)

    def test_override_rejects_other_repos_bad_shas_empty_and_main_pin(self):
        for bad in (
            {},
            {"lakekeeper-ubi": "a" * 40},
            {"seaweedfs-ubi": "A" * 40},
            {"seaweedfs-ubi": "a" * 39},
            {"seaweedfs-ubi": "refs/pull/80/head"},
            {"seaweedfs-ubi": MAIN["seaweedfs-ubi"]},
            ["seaweedfs-ubi"],
        ):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                phase_d_build.overrides(self.override(bad), MAIN)

    def test_apply_mutates_the_shared_pin_dict_only_for_overridden_repos(self):
        pins = dict(MAIN)
        identity = id(pins)
        evidence = phase_d_build.apply(pins)
        self.assertEqual(id(pins), identity)
        self.assertEqual(evidence["main"], MAIN)
        for repo, revision in MAIN.items():
            expected = evidence["override"].get(repo, revision)
            self.assertEqual(pins[repo], expected)


class Placement(unittest.TestCase):
    def load(self, name):
        return yaml.safe_load((ROOT / ".github/workflows" / name).read_text())

    def test_phase_d1_is_on_demand_only_and_schedules_run_t13(self):
        workflow = self.load("t13.yml")
        triggers = workflow.get("on", workflow.get(True))
        self.assertEqual(set(triggers), {"schedule", "workflow_dispatch"})
        profile = triggers["workflow_dispatch"]["inputs"]["profile"]
        self.assertEqual(
            profile["options"], ["t13", "phase-d1", "phase-d2", "phase-d3", "idp-exchange"]
        )
        self.assertEqual(profile["default"], "t13")
        self.assertEqual(
            workflow["jobs"]["t13"]["with"], {"profile": "${{ inputs.profile || 't13' }}"}
        )
        for name in ("integration.yml", "idp-bakeoff.yml", "authz-evaluation.yml"):
            text = (ROOT / ".github/workflows" / name).read_text()
            self.assertNotIn("phase_d", text, name)
            self.assertNotIn("phase-d1", text, name)

    def test_native_job_runs_exactly_one_profile_with_unchanged_gates(self):
        job = self.load("t13-native.yml")["jobs"]["native"]
        steps = {step.get("name"): step for step in job["steps"]}
        t13 = next(s for s in job["steps"] if "auth_probe.py whole-stack" in s.get("run", ""))
        d1 = next(s for s in job["steps"] if "phase_d1.py" in s.get("run", ""))
        self.assertIn("inputs.profile == 't13'", t13["if"])
        self.assertIn("inputs.profile == 'phase-d1'", d1["if"])
        build = steps["Build exact pinned source with owner scripts"]["run"]
        provenance = steps["Strict image provenance (mandatory gate)"]["run"]
        self.assertIn("integration/build.py", build)
        self.assertIn("phase_d_build.py build", build)
        self.assertIn("integration/verify.py", provenance)
        self.assertIn("phase_d_build.py verify", provenance)
        self.assertNotIn("if", steps["Strict image provenance (mandatory gate)"])
        self.assertTrue(all("continue-on-error" not in step for step in job["steps"]))
        # Profile values never reach a shell through template expansion.
        self.assertTrue(all("inputs." not in step.get("run", "") for step in job["steps"]))
        self.assertEqual(job["env"]["PROFILE"], "${{ inputs.profile }}")


class Contracts(unittest.TestCase):
    def test_vendor_identity_is_warehouse_scoped_and_never_admin(self):
        identity = phase_d1.vendor_identity("access", "secret")
        self.assertEqual(identity["name"], "lakekeeper")
        self.assertNotIn("Admin", json.dumps(identity["actions"]))
        self.assertTrue(all(a.endswith(":d1-lake") for a in identity["actions"]))

    def test_role_ceiling_is_prefix_scoped_and_trusts_only_lakekeeper(self):
        document = phase_d1.iam_document("key")
        text = json.dumps(document["policies"])
        self.assertNotIn('"s3:*"', text)
        self.assertNotIn("arn:aws:s3:::d1-lake/*", text)
        self.assertEqual(document["policy"]["defaultEffect"], "Deny")
        self.assertEqual(document["sts"]["signingKey"], "key")
        (role,) = document["roles"]
        (statement,) = role["trustPolicy"]["Statement"]
        self.assertEqual(
            statement["Principal"], {"AWS": "arn:aws:iam::000000000000:user/lakekeeper"}
        )
        for item in document["policies"][0]["document"]["Statement"]:
            resources = item["Resource"]
            if item["Action"] == ["s3:GetBucketLocation"]:
                self.assertEqual(resources, ["arn:aws:s3:::d1-lake"])
            elif item["Action"] == ["s3:ListBucket"]:
                self.assertEqual(
                    item["Condition"]["StringLike"]["s3:prefix"], ["phase-d/*", "phase-d-short/*"]
                )
            else:
                self.assertTrue(all(r.endswith("/*") and "/phase-d" in r for r in resources))

    def test_storage_profile_matches_the_plan(self):
        profile = phase_d1.storage_profile("https://s3:8333", 900)
        self.assertIs(profile["sts-enabled"], True)
        self.assertIs(profile["remote-signing-enabled"], False)
        self.assertEqual(profile["sts-token-validity-seconds"], 900)
        self.assertEqual(profile["sts-endpoint"], "https://s3:8333")
        self.assertEqual(profile["flavor"], "s3-compat")
        self.assertNotIn("sts-session-policy-principal", profile)

    def test_credential_requires_all_temporary_fields_in_both_places(self):
        config = {
            "s3.access-key-id": "a",
            "s3.secret-access-key": "s",
            "s3.session-token": "t",
            "s3.session-token-expires-at-ms": "1000",
        }
        body = {
            "config": dict(config),
            "storage-credentials": [{"prefix": "s3://w/p", "config": config}],
        }
        self.assertEqual(phase_d1.credential(body)["expires_at_ms"], 1000)
        for field in phase_d1.TEMPORARY:
            missing = json.loads(json.dumps(body))
            del missing["storage-credentials"][0]["config"][field]
            with self.subTest(field=field), self.assertRaises(AssertionError):
                phase_d1.credential(missing)
            mismatch = json.loads(json.dumps(body))
            mismatch["config"][field] = "other"
            with self.subTest(field=field), self.assertRaises(AssertionError):
                phase_d1.credential(mismatch)
        with self.assertRaises(AssertionError):
            phase_d1.credential({"config": config, "storage-credentials": []})
        # The credentials endpoint returns storage-credentials only.
        only = {"storage-credentials": body["storage-credentials"]}
        self.assertEqual(phase_d1.credential(only)["access"], "a")

    def test_session_policy_is_read_from_token_claims(self):
        policy = phase_d1.expected_policy("phase-d/ns/a", "read")
        decoded = phase_d1.session_policy(
            token({"spol": json.dumps(policy), "iat": 100, "exp": 1000, "sub": "x"})
        )
        self.assertEqual(decoded["policies"], {"spol": policy})
        self.assertEqual(decoded["token_lifetime_seconds"], 900)
        self.assertEqual(phase_d1.session_policy("opaque"), {"decodable": False})

    def test_policy_scope_rejects_other_tables_and_wildcards(self):
        policy = phase_d1.expected_policy("phase-d/ns/a", "write")
        self.assertTrue(phase_d1.policy_scope(policy, "phase-d/ns/a", ["phase-d/ns/b"]))
        with self.assertRaises(AssertionError):
            phase_d1.policy_scope(policy, "phase-d/ns/b", [])
        with self.assertRaises(AssertionError):
            phase_d1.policy_scope(policy, "phase-d/ns/a", ["phase-d/ns/a"])
        widened = json.loads(json.dumps(policy))
        widened["Statement"][0]["Action"] = "s3:*"
        with self.assertRaises(AssertionError):
            phase_d1.policy_scope(widened, "phase-d/ns/a", [])
        read = phase_d1.expected_policy("k", "read")["Statement"][0]["Action"]
        self.assertEqual(read, ["s3:GetObject", "s3:GetObjectVersion"])

    def test_trino_catalog_removes_static_keys_and_enables_vending(self):
        text = (ROOT / "integration/trino/catalog/iceberg.properties").read_text()
        text = text.replace("warehouse=qualification", "warehouse=bakeoff")
        changed = phase_d1.iceberg_properties(text)
        self.assertIn("iceberg.rest-catalog.vended-credentials-enabled=true", changed)
        self.assertIn("iceberg.rest-catalog.warehouse=phase-d", changed)
        self.assertNotIn("S3_ACCESS_KEY_ID", changed)
        self.assertEqual(phase_d1.iceberg_properties(changed), changed)
        # The checked-in main catalog is unchanged: static keys, vending off.
        main = (ROOT / "integration/trino/catalog/iceberg.properties").read_text()
        self.assertIn("vended-credentials-enabled=false", main)
        self.assertIn("s3.aws-access-key=${ENV:S3_ACCESS_KEY_ID}", main)

    def test_object_key_accepts_only_the_warehouse_bucket(self):
        self.assertEqual(phase_d1.object_key("s3://d1-lake/phase-d/n/t/"), "phase-d/n/t")
        for bad in ("s3://warehouse/phase-d/x", "https://d1-lake/phase-d/x"):
            with self.subTest(bad=bad), self.assertRaises(AssertionError):
                phase_d1.object_key(bad)


class ScrubbedClient(unittest.TestCase):
    def test_environment_has_no_credential_source(self):
        env = phase_d1.scrubbed_env("/ca.pem", "/tmp/home")
        self.assertFalse(any(name in env for name in phase_d1_client.STATIC_ENV))
        self.assertEqual(env["AWS_CONFIG_FILE"], os.devnull)
        self.assertEqual(env["AWS_SHARED_CREDENTIALS_FILE"], os.devnull)

    def test_client_refuses_any_static_source(self):
        session = types.SimpleNamespace(get_credentials=lambda: None)
        fake = types.ModuleType("botocore.session")
        fake.get_session = lambda: session
        parent = types.ModuleType("botocore")
        parent.session = fake
        modules = {"botocore": parent, "botocore.session": fake}
        env = phase_d1.scrubbed_env("/ca.pem", "/tmp/home")
        with patch.dict(sys.modules, modules), patch.dict(os.environ, env, clear=True):
            self.assertIsNone(phase_d1_client.no_static_credentials()["botocore_default_chain"])
            for name in ("AWS_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY", "AWS_PROFILE"):
                with patch.dict(os.environ, {name: "x"}), self.assertRaises(AssertionError):
                    phase_d1_client.no_static_credentials()
            session.get_credentials = lambda: object()
            with self.assertRaises(AssertionError):
                phase_d1_client.no_static_credentials()

    def test_denial_requires_a_storage_refusal(self):
        def refuse():
            raise PermissionError("Forbidden")

        def unrelated():
            raise ConnectionError("connection refused")

        self.assertEqual(phase_d1_client.denied(refuse)["type"], "PermissionError")
        with self.assertRaises(AssertionError):
            phase_d1_client.denied(unrelated)
        with self.assertRaises(AssertionError):
            phase_d1_client.denied(lambda: None)


if __name__ == "__main__":
    unittest.main()

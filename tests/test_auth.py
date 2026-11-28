"""Regression gates for the additional authenticated profile and both image outputs."""

import copy
import json
import re
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
import verify
from auth_fixture import TRINO_JWT_USER_PATTERN, credentials
from auth_redact import redact_reports, retain


class AuthGates(unittest.TestCase):
    def test_both_authz_outputs_must_pass_provenance(self):
        child = {
            "status": "pass",
            "revision": "a" * 40,
            "architecture": "amd64",
            "provenance_errors": [],
        }
        good = {
            "status": "pass",
            "revision": "a" * 40,
            "architecture": "amd64",
            "expected_architecture": "amd64",
            "images": {"authz": copy.deepcopy(child), "lakekeeper-authz": copy.deepcopy(child)},
        }
        with TemporaryDirectory() as directory:
            path = Path(directory)
            for image in ("authz", "lakekeeper-authz"):
                for key, value in (
                    ("status", "fail"),
                    ("revision", "b" * 40),
                    ("architecture", "arm64"),
                    ("provenance_errors", ["missing label"]),
                ):
                    broken = copy.deepcopy(good)
                    broken["images"][image][key] = value
                    (path / "builds.json").write_text(json.dumps({"datopsis-authz": broken}))
                    with (
                        patch.object(verify, "REPORTS", path),
                        patch.object(verify, "PINS", {"datopsis-authz": "a" * 40}),
                        patch.object(verify, "native_architecture", return_value="amd64"),
                    ):
                        with self.subTest(image=image, key=key), self.assertRaises(AssertionError):
                            verify.main()

    def test_slice4c_credential_scope_fails_closed(self):
        common = Mock(WORK=Path("/fixture"))
        files = {
            "gateway-key": "gateway",
            "trino-key": "trino",
            "cedar-owner-db-url": "postgres://openfga:owner@db/authz",
            "cedar-db-url": "postgres://authz_runtime:runtime@db/authz",
        }
        common.run.side_effect = lambda *args: files[args[-1].name]
        state = {"grants": [{"subject": "user:oidc~operator"}]}
        fixture = Mock()
        fixture.snapshot.return_value = state
        with patch.dict(sys.modules, {"s1_fixture": fixture}):
            for statuses, accepted in (
                ([200, 401, 400], True),
                ([200, 403, 400], True),
                ([200, 200, 400], False),
                ([200, 401, 403], False),
                ([403, 401, 400], False),
            ):
                catalog = Mock()
                catalog.http.request.side_effect = [Mock(status_code=s) for s in statuses]
                with self.subTest(statuses=statuses):
                    if accepted:
                        result = credentials(common, catalog, "admin")
                        self.assertEqual(result["gateway_mutate_refused"], statuses[1])
                        requests = catalog.http.request.call_args_list
                        self.assertEqual(
                            requests[0].kwargs["headers"]["Authorization"], "Bearer gateway"
                        )
                        self.assertEqual(requests[1].kwargs["json"]["remove"], False)
                    else:
                        with self.assertRaises(AssertionError):
                            credentials(common, catalog, "admin")
            for filename, value in (
                ("gateway-key", "admin"),
                ("cedar-db-url", files["cedar-owner-db-url"]),
            ):
                with self.subTest(filename=filename), patch.dict(files, {filename: value}):
                    with self.assertRaises(AssertionError):
                        credentials(common, Mock(), "admin")

    def test_jwt_mapping_cannot_append_an_empty_suffix_identity(self):
        # Java Matcher.replaceAll and Python re.sub both replace every match,
        # including an unanchored empty suffix. The fixture must map exactly once.
        for subject in ("human-subject", "lakekeeper", "trino-catalog"):
            self.assertEqual(
                re.sub(TRINO_JWT_USER_PATTERN, lambda match: "oidc~" + match[1], subject),
                "oidc~" + subject,
            )
        self.assertIsNone(re.fullmatch(TRINO_JWT_USER_PATTERN, ""))
        self.assertIsNone(re.fullmatch(TRINO_JWT_USER_PATTERN, "human\nother"))

    def test_final_redaction_covers_late_tracebacks_and_all_suite_secrets(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            inventory = root / "private/inventory.json"
            retain(inventory, ["first-suite-secret"])
            values = retain(inventory, ["second-suite-secret"])
            log = root / "t13-whole-stack.log"
            log.write_text("first-suite-secret")
            redact_reports(root, values)
            with log.open("a") as output:
                output.write("\nlate traceback: second-suite-secret Bearer unregistered-token")
            build_log = root / "build.log"
            build_log.write_text("first-suite-secret")
            redact_reports(root, retain(inventory), extra_files=("build.log",))
            self.assertNotIn("first-suite-secret", build_log.read_text())
            self.assertNotIn("first-suite-secret", log.read_text())
            self.assertNotIn("second-suite-secret", log.read_text())
            self.assertNotIn("unregistered-token", log.read_text())
            log.write_text("-----BEGIN PRIVATE KEY-----")
            with self.assertRaises(AssertionError):
                redact_reports(root, values)
            inventory.write_text('{"invalid":"inventory"}')
            with self.assertRaises(AssertionError):
                retain(inventory)

    def test_authenticated_stages_are_mandatory_and_additional(self):
        jobs = yaml.safe_load(Path(".github/workflows/integration.yml").read_text())["jobs"]
        steps = jobs["architectures"]["steps"]
        commands = [step.get("run", "") for step in steps]
        original = next(
            i for i, command in enumerate(commands) if "python integration/probe.py" in command
        )
        self.assertFalse(any("auth_probe.py whole-stack" in command for command in commands))
        index = next(i for i, command in enumerate(commands) if "auth_probe.py c1-c8" in command)
        self.assertGreater(index, original)
        self.assertNotIn("continue-on-error", steps[index])
        self.assertEqual(
            steps[index]["if"], "${{ !cancelled() && steps.build.outcome == 'success' }}"
        )
        self.assertEqual(jobs["integration"]["name"], "Integration")


if __name__ == "__main__":
    unittest.main()

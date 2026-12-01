"""D2 stays on demand and cannot bypass source/provenance or required gates."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integration"))
import phase_d2  # noqa: E402
import phase_d_build  # noqa: E402


class D2Contracts(unittest.TestCase):
    def test_operator_credentials_cannot_be_mounted_directly_or_via_a_parent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            operator = root / "operator-check"
            for source in [operator, operator / "token", operator / "identity.pem", root]:
                self.assertFalse(phase_d2.operator_credentials_isolated([source], operator))
            self.assertTrue(
                phase_d2.operator_credentials_isolated(
                    [root / "config.json", root / "gateway-client.pem"], operator
                )
            )

    def test_only_d2_may_override_authz_and_storage_with_full_test_pins(self):
        pins = json.loads((ROOT / "images.lock.json").read_text())
        value = {"seaweedfs-ubi": "a" * 40, "datopsis-authz": "b" * 40, "rauthy-ubi": "c" * 40}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pins.json"
            path.write_text(json.dumps(value))
            self.assertEqual(phase_d_build.overrides(path, pins, profile="phase-d2"), value)
            with self.assertRaises(AssertionError):
                phase_d_build.overrides(path, pins, profile="phase-d1")
            for repo in ("trino-ubi", "lakekeeper-ubi"):
                path.write_text(json.dumps({repo: "a" * 40}))
                with self.assertRaises(AssertionError):
                    phase_d_build.overrides(path, pins, profile="phase-d2")

    def test_phase_d1_still_rejects_a_rauthy_only_override(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pins.json"
            path.write_text(json.dumps({"rauthy-ubi": "c" * 40}))
            with self.assertRaises(AssertionError):
                phase_d_build.overrides(path, profile="phase-d1")

    def test_d2_uses_the_existing_two_native_jobs_only_on_demand(self):
        dispatch = yaml.safe_load((ROOT / ".github/workflows/t13.yml").read_text())
        trigger = dispatch.get("on", dispatch.get(True))
        self.assertNotIn("pull_request", trigger)
        self.assertEqual(trigger["workflow_dispatch"]["inputs"]["profile"]["default"], "t13")
        native = yaml.safe_load((ROOT / ".github/workflows/t13-native.yml").read_text())["jobs"][
            "native"
        ]
        self.assertEqual(
            [r["arch"] for r in native["strategy"]["matrix"]["include"]], ["amd64", "arm64"]
        )
        step = next(s for s in native["steps"] if "integration/phase_d2.py" in s.get("run", ""))
        self.assertIn("inputs.profile == 'phase-d2'", step["if"])
        self.assertNotIn("continue-on-error", step)
        for name in ("integration.yml", "authz-evaluation.yml"):
            self.assertNotIn("phase-d2", (ROOT / ".github/workflows" / name).read_text())

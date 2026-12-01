"""D3 stays on demand, keeps Trino's protected path BLOCKED and classifies probes strictly."""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integration"))
import phase_d1_client  # noqa: E402
import phase_d3  # noqa: E402
import phase_d_build  # noqa: E402


def http(status, **flags):
    return {
        "outcome": "http",
        "status": status,
        "credential": False,
        "access_token": False,
        "bucket_names": False,
    } | flags


class D3Contracts(unittest.TestCase):
    def test_d3_pins_match_d2_and_only_d3_may_add_trino(self):
        d2 = json.loads((ROOT / "phase-d2.pins.json").read_text())
        d3 = json.loads((ROOT / "phase-d3.pins.json").read_text())
        self.assertEqual(d3, d2 | {"trino-ubi": "dfd221990f0cb5b85a4e940c464cb0b8145d9e21"})
        self.assertEqual(
            phase_d_build.overrides(ROOT / "phase-d3.pins.json", profile="phase-d3"), d3
        )
        pins = json.loads((ROOT / "images.lock.json").read_text())
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pins.json"
            path.write_text(json.dumps({"trino-ubi": "a" * 40}))
            self.assertEqual(
                phase_d_build.overrides(path, pins, profile="phase-d3"), {"trino-ubi": "a" * 40}
            )
            for profile in ("phase-d1", "phase-d2"):
                with self.assertRaises(AssertionError):
                    phase_d_build.overrides(path, pins, profile=profile)
            for repo in ("lakekeeper-ubi", "rauthy-ubi", "sail-ubi", "nginx-ubi"):
                path.write_text(json.dumps({repo: "a" * 40}))
                with self.assertRaises(AssertionError):
                    phase_d_build.overrides(path, pins, profile="phase-d3")
            path.write_text(json.dumps({"trino-ubi": pins["trino-ubi"]}))
            with self.assertRaises(AssertionError):
                phase_d_build.overrides(path, pins, profile="phase-d3")

    def test_d3_runs_only_on_demand_in_both_native_jobs(self):
        dispatch = yaml.safe_load((ROOT / ".github/workflows/t13.yml").read_text())
        trigger = dispatch.get("on", dispatch.get(True))
        self.assertNotIn("pull_request", trigger)
        self.assertIn("phase-d3", trigger["workflow_dispatch"]["inputs"]["profile"]["options"])
        self.assertEqual(trigger["workflow_dispatch"]["inputs"]["profile"]["default"], "t13")
        native = yaml.safe_load((ROOT / ".github/workflows/t13-native.yml").read_text())["jobs"][
            "native"
        ]
        self.assertEqual(
            [r["arch"] for r in native["strategy"]["matrix"]["include"]], ["amd64", "arm64"]
        )
        step = next(s for s in native["steps"] if "integration/phase_d3.py" in s.get("run", ""))
        self.assertIn("inputs.profile == 'phase-d3'", step["if"])
        self.assertNotIn("continue-on-error", step)
        for name in ("integration.yml", "authz-evaluation.yml"):
            self.assertNotIn("phase-d3", (ROOT / ".github/workflows" / name).read_text())

    def test_trino_protected_cases_are_attempted_not_reported_blocked(self):
        self.assertEqual(phase_d3.BLOCKED, {})
        for case in (
            "D07_trino_protected_credentials",
            "D07_trino_row_filters_and_masks",
            "D07_trino_impersonation",
            "D07_trino_arbitrary_path",
            "D07_trino_credential_extraction",
            "D07_connector_certificate_isolation",
            phase_d3.SAIL_CASE,
        ):
            self.assertIn(case, phase_d3.CASES)
        self.assertEqual(len(set(phase_d3.CASES)), len(phase_d3.CASES))

    def test_probe_refusal_requires_no_secret_material(self):
        self.assertTrue(phase_d3.refused({"outcome": "tls_refused", "error": "SSLError"}))
        self.assertTrue(phase_d3.refused(http(401)))
        self.assertTrue(phase_d3.refused(http(403)))
        for result in (
            http(200),
            http(302),
            http(500),
            http(403, credential=True),
            http(400, access_token=True),
            http(403, bucket_names=True),
            {"outcome": "unreachable", "error": "ConnectionRefusedError"},
        ):
            self.assertFalse(phase_d3.refused(result), result)

    def test_gateway_fingerprint_matches_the_ledger_definition(self):
        expected = hashlib.sha256(
            b"datopsis:catalog-issuance:access-key-id:v1\0" + b"AKIDEXAMPLE"
        ).hexdigest()
        self.assertEqual(phase_d3.gateway_fingerprint("AKIDEXAMPLE"), expected)

    def test_client_refusal_is_bounded_and_never_accepts_success(self):
        def expired():
            raise OSError("An error occurred (ExpiredToken) when calling GetObject")

        evidence = phase_d1_client.refused(expired, phase_d1_client.EXPIRED)
        self.assertEqual(evidence["type"], "OSError")
        with self.assertRaises(AssertionError):
            phase_d1_client.refused(lambda: b"rows", phase_d1_client.EXPIRED)

        def timeout():
            raise TimeoutError("read timed out")

        with self.assertRaises(AssertionError):
            phase_d1_client.refused(timeout, phase_d1_client.EXPIRED)
        with patch.object(phase_d1_client.time, "monotonic", side_effect=[0.0, 61.0]):
            with self.assertRaises(AssertionError):
                phase_d1_client.refused(expired, phase_d1_client.EXPIRED)
        # Keyless: any refusal counts, but success never does.
        self.assertEqual(phase_d1_client.refused(timeout, None)["type"], "TimeoutError")
        with self.assertRaises(AssertionError):
            phase_d1_client.refused(lambda: [], None)


if __name__ == "__main__":
    unittest.main()

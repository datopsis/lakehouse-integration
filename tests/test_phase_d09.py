"""D09 admission, client binding and the passive S3 audit protocol."""

import contextlib
import io
import json
import runpy
import socket
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integration"))
import phase_d09 as d09  # noqa: E402
import phase_d_build  # noqa: E402
from phase_d09_capture import Capture  # noqa: E402


class D09Contracts(unittest.TestCase):
    def test_owner_pins_and_dispatch_only(self):
        pins = phase_d_build.overrides(ROOT / "phase-d09.pins.json", profile="phase-d09")
        d3 = json.loads((ROOT / "phase-d3.pins.json").read_text())
        self.assertEqual(pins, d3)
        self.assertEqual(pins, {})
        self.assertEqual(
            json.loads((ROOT / "images.lock.json").read_text())["datopsis-authz"],
            "f504c780fdb414801b1e9b02fbc10fe19859ad89",
        )
        workflow = yaml.safe_load((ROOT / ".github/workflows/t13.yml").read_text())
        triggers = workflow.get("on", workflow.get(True))
        self.assertEqual(set(triggers), {"schedule", "workflow_dispatch"})
        self.assertIn("phase-d09", triggers["workflow_dispatch"]["inputs"]["profile"]["options"])
        native = yaml.safe_load((ROOT / ".github/workflows/t13-native.yml").read_text())
        step = next(
            s
            for s in native["jobs"]["native"]["steps"]
            if "integration/phase_d09.py" in s.get("run", "")
        )
        self.assertIn("github.event_name == 'workflow_dispatch'", step["if"])
        self.assertIn("inputs.profile == 'phase-d09'", step["if"])
        self.assertNotIn("continue-on-error", step)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pins.json"
            path.write_text(json.dumps({"sail-ubi": "a" * 40}))
            with self.assertRaises(AssertionError):
                phase_d_build.overrides(path, profile="phase-d09")

    def test_cache_keys_use_the_effective_broker_pin(self):
        import build

        pins = json.loads((ROOT / "images.lock.json").read_text())
        output = io.StringIO()
        with (
            patch.object(build, "PINS", pins),
            patch.object(build, "native_architecture", return_value="amd64"),
            patch.dict("os.environ", {"PROFILE": "phase-d09"}),
            contextlib.redirect_stdout(output),
        ):
            runpy.run_path(str(ROOT / "integration/image_cache.py"), run_name="__main__")
        self.assertIn("datopsis-authz-f504c780fdb414801b1e9b02fbc10fe19859ad89-", output.getvalue())

    def test_binding_requires_explicit_consistent_client_claims(self):
        claims = {"sub": "team-a", "aud": "team-a", "azp": "team-a", "iat": 100, "exp": 1000}
        self.assertEqual(d09.claim_summary(claims, "team-a"), claims)
        for change in (
            {"sub": "team-b"},
            {"aud": "team-b"},
            {"client_id": "team-b"},
            {"exp": 1001},
            {"exp": 100},
        ):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                d09.claim_summary(claims | change, "team-a")
        with self.assertRaises(AssertionError):
            d09.claim_summary({k: v for k, v in claims.items() if k != "azp"}, "team-a")

    def test_fluent_json_stream_split_records_and_secret_field_exclusion(self):
        with tempfile.TemporaryDirectory() as directory:
            capture = Capture(Path(directory) / "fresh" / "audit")
            capture.start()
            try:
                config = json.loads((capture.path / "config.json").read_text())
                self.assertEqual(config["fluent_network"], "unix")
                self.assertTrue(config["marshal_as_json"])
                row = [
                    "s3.access",
                    123,
                    {
                        "status": 403,
                        "operation": "REST.GET.OBJECT",
                        "error_code": "AccessDenied",
                        "access_key_id": "CANARY_SECRET",
                        "request_uri": "CANARY_SECRET",
                        "key": "/warehouse/table/metadata.json",
                    },
                    {},
                ]
                data = json.dumps(row).encode()
                with socket.socket(socket.AF_UNIX) as client:
                    client.connect(str(capture.path / "audit.sock"))
                    client.sendall(data[:20])
                    client.sendall(data[20:] + data)
                deadline = time.monotonic() + 2
                while len(capture.rows) < 2 and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(len(capture.rows), 2)
                self.assertEqual(capture.rows[0]["status"], 403)
                self.assertNotIn("CANARY_SECRET", json.dumps(capture.rows))
                self.assertEqual(capture.errors, [])
                capture.accept(["s3.access", 123, {"status": 0}, {}])
                with self.assertRaises(AssertionError):
                    capture.since(0)
            finally:
                capture.close()


if __name__ == "__main__":
    unittest.main()

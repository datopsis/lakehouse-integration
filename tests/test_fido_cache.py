"""Lock identity and unconditional verification are the cache trust boundary."""

import ast
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integration"))
import fido  # noqa: E402


class FidoCache(unittest.TestCase):
    def test_manual_evaluation_uses_the_same_pin_and_cache(self):
        tree = ast.parse((ROOT / "evaluation/authz/rauthy.py").read_text())
        revision = next(
            node.value.value
            for node in tree.body
            if isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "REVISION" for t in node.targets)
        )
        self.assertEqual(
            revision, json.loads((ROOT / "images.lock.json").read_text())["rauthy-ubi"]
        )
        from auth_build import rauthy

        env = {"IMAGE": "test"}
        self.assertEqual(
            rauthy(ROOT / ".sources/rauthy-ubi", env, "amd64"), ["bash", "scripts/build.sh"]
        )
        self.assertEqual(env["FIDO_MDS_CACHE_DIR"], str(fido.CACHE))

    def test_key_changes_with_lock_and_rejects_architecture_drift(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            (source / "artifacts/locks").mkdir(parents=True)
            for digest in ("a" * 64, "b" * 64):
                for arch in ("amd64", "arm64"):
                    (source / f"artifacts/locks/{arch}.json").write_text(
                        json.dumps({"downloads": {"fido-mds": {"sha256": digest}}})
                    )
                self.assertEqual(fido.locked_key(source), f"fido-mds-{digest}")
            (source / "artifacts/locks/arm64.json").write_text(
                json.dumps({"downloads": {"fido-mds": {"sha256": "c" * 64}}})
            )
            with self.assertRaises(ValueError):
                fido.locked_key(source)

    def test_owner_verification_runs_with_and_without_cached_bytes(self):
        for hit in (False, True):
            with self.subTest(hit=hit), tempfile.TemporaryDirectory() as directory:
                cache = Path(directory)
                if hit:
                    (cache / "fido-mds.jwt").write_text("mock cached bytes")
                revision = json.loads((ROOT / "images.lock.json").read_text())["rauthy-ubi"]
                with (
                    patch.object(fido, "SOURCE", ROOT),
                    patch.object(fido, "CACHE", cache),
                    patch.object(fido, "locked_key", return_value="fido-mds-" + "a" * 64),
                    patch.object(sys, "argv", ["fido.py"]),
                    patch.dict(fido.os.environ, {"INTEGRATION_ARCH": "arm64"}, clear=True),
                    patch.object(fido.subprocess, "check_output", side_effect=[revision, ""]),
                    patch.object(fido.subprocess, "run") as verify,
                ):
                    fido.main()
                verify.assert_called_once()
                args, kwargs = verify.call_args
                self.assertEqual(
                    args[0][1:4],
                    ["scripts/artifacts.py", "acquire-fido", "artifacts/locks/arm64.json"],
                )
                self.assertEqual(kwargs["env"]["FIDO_MDS_CACHE_DIR"], str(cache))
                self.assertTrue(kwargs["check"])

    def test_every_source_build_workflow_verifies_before_save_and_build(self):
        for name, job in (
            ("integration.yml", "architectures"),
            ("t13-native.yml", "native"),
            ("authz-evaluation.yml", "evaluate"),
            ("idp-bakeoff.yml", "evaluate"),
        ):
            with self.subTest(workflow=name):
                workflow = yaml.safe_load((ROOT / ".github/workflows" / name).read_text())
                steps = workflow["jobs"][job]["steps"]
                by_id = {s["id"]: s for s in steps if "id" in s}
                self.assertIn("integration/fido.py --cache-key", by_id["fido-key"]["run"])
                restore = by_id["fido-cache"]
                verify = by_id["fido-verified"]
                self.assertEqual(restore["with"]["key"], "${{ steps.fido-key.outputs.key }}")
                self.assertNotIn("restore-keys", restore["with"])
                self.assertEqual(verify["run"], "python3 integration/fido.py")
                self.assertEqual(
                    verify.get("if"),
                    "${{ inputs.suite == 'authorization' }}" if name == "idp-bakeoff.yml" else None,
                )
                save = next(
                    s for s in steps if s.get("name") == "Save only owner-verified FIDO bytes"
                )
                self.assertIn("steps.fido-verified.outcome == 'success'", save["if"])
                self.assertEqual(save["with"], restore["with"])
                self.assertLess(steps.index(restore), steps.index(verify))
                self.assertLess(steps.index(verify), steps.index(save))
                self.assertLess(steps.index(save), steps.index(by_id["build"]))

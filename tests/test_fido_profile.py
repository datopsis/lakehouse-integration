"""The FIDO precheck selects the same reviewed D2 pin as the native image build."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integration"))
import fido  # noqa: E402
import phase_d_build  # noqa: E402


class FidoProfileSelection(unittest.TestCase):
    def test_precheck_and_build_keep_the_main_rauthy_pin_without_acquiring_artifacts(self):
        for profile in (None, "t13", "phase-d1", "phase-d2", "phase-d3"):
            with self.subTest(profile=profile), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                source = root / "verifier"
                (source / "artifacts/locks").mkdir(parents=True)
                for arch in ("amd64", "arm64"):
                    (source / f"artifacts/locks/{arch}.json").write_text(
                        json.dumps({"downloads": {"fido-mds": {"sha256": "d" * 64}}})
                    )
                pins = {"rauthy-ubi": "a" * 40, "datopsis-authz": "c" * 40}
                (root / "images.lock.json").write_text(json.dumps(pins))
                (root / "phase-d2.pins.json").write_text(json.dumps({"datopsis-authz": "b" * 40}))
                (root / "phase-d3.pins.json").write_text(json.dumps({"datopsis-authz": "e" * 40}))
                with patch.object(phase_d_build, "ROOT", root):
                    build_pins = dict(pins)
                    if profile in ("phase-d2", "phase-d3"):
                        phase_d_build.apply(build_pins, profile=profile)
                expected = build_pins["rauthy-ubi"]
                env = {} if profile is None else {"PROFILE": profile}
                with (
                    patch.object(fido, "ROOT", root),
                    patch.object(fido, "SOURCE", source),
                    patch.object(phase_d_build, "ROOT", root),
                    patch.dict(fido.os.environ, env, clear=True),
                    patch.object(sys, "argv", ["fido.py", "--cache-key"]),
                    patch.object(
                        fido.subprocess, "check_output", side_effect=[expected + "\n", ""]
                    ),
                    patch.object(fido.subprocess, "run") as acquire,
                    contextlib.redirect_stdout(io.StringIO()) as output,
                ):
                    fido.main()
                acquire.assert_not_called()
                self.assertEqual(output.getvalue(), "key=fido-mds-" + "d" * 64 + "\n")

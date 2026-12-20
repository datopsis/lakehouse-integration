"""No network: transient retries retain strict locked-byte verification."""

import hashlib
import io
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "evaluation/idp"))
from download import acquire  # noqa: E402


class Acquisition(unittest.TestCase):
    def run_download(self, responses, content=b"locked"):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        target = Path(directory.name) / "artifact"
        with (
            patch("download.urllib.request.urlopen", side_effect=responses) as network,
            patch("download.time.sleep") as sleep,
        ):
            try:
                acquire(
                    "https://example.test/locked",
                    target,
                    len(content),
                    hashlib.sha256(content).hexdigest(),
                )
            finally:
                self.assertFalse(target.with_suffix(".partial").exists())
                self.network_calls = network.call_count
                self.delays = [call.args[0] for call in sleep.call_args_list]
        return target.read_bytes()

    def test_transient_errors_retry_and_verify_success(self):
        for error in [
            ConnectionError("reset"),
            TimeoutError(),
            urllib.error.URLError("connection"),
            *[
                urllib.error.HTTPError("url", code, "transient", {}, None)
                for code in (429, 500, 503, 599)
            ],
        ]:
            with self.subTest(error=error):
                self.assertEqual(
                    self.run_download([error, error, io.BytesIO(b"locked")]), b"locked"
                )
                self.assertEqual(self.network_calls, 3)
                self.assertEqual(self.delays, [1, 2])

    def test_other_http_errors_never_retry(self):
        for code in (400, 401, 403, 404, 408):
            with self.subTest(code=code), self.assertRaises(urllib.error.HTTPError):
                self.run_download([urllib.error.HTTPError("url", code, "refused", {}, None)])
            self.assertEqual(self.network_calls, 1)
            self.assertEqual(self.delays, [])

    def test_transient_attempts_are_bounded(self):
        with self.assertRaises(TimeoutError):
            self.run_download([TimeoutError()] * 3)
        self.assertEqual(self.network_calls, 3)
        self.assertEqual(self.delays, [1, 2])

    def test_corrupt_bytes_after_retry_fail_without_publication(self):
        for content in (b"wrong!", b"short", b"too long"):
            with self.subTest(content=content), self.assertRaises(ValueError):
                self.run_download([TimeoutError(), io.BytesIO(content)])
            self.assertEqual(self.network_calls, 2)

    def test_successful_download_is_verified(self):
        self.assertEqual(self.run_download([io.BytesIO(b"locked")]), b"locked")
        self.assertEqual(self.network_calls, 1)

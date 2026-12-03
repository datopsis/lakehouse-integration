"""Metadata logging excludes headers/body; owner sources stay immutable."""

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integration"))
from phase_d09_diagnostics import Diagnostics, catalog_logging, token_config  # noqa: E402


class DiagnosticCapture(unittest.TestCase):
    def test_catalog_log_only_method_raw_uri_and_status(self):
        profile = """http {
    log_format tls_json escape=json '{"uri":"$uri","header":"$http_authorization"}';
    access_log /dev/stdout tls_json if=$is_application_request;
    server { location / { proxy_pass https://127.0.0.1:8182; } }
}"""
        changed = catalog_logging(profile)
        self.assertIn('"request_uri":"$request_uri"', changed)
        self.assertNotIn("$uri", changed)
        self.assertNotIn("$http_authorization", changed)
        self.assertIn("proxy_pass https://127.0.0.1:8182;", changed)
        with self.assertRaises(AssertionError):
            catalog_logging("unknown profile")

    def test_observer_has_allowlisted_metadata_and_verified_passthrough(self):
        config = token_config("https://rauthy.idp.test:8443/auth/v1/oidc/token")
        log = next(line for line in config.splitlines() if "log_format" in line)
        for forbidden in ("$request_body", "$http_", "$request_uri", "$args"):
            self.assertNotIn(forbidden, log)
        self.assertIn('default "other_or_missing"', config)
        self.assertEqual(config.count("proxy_ssl_verify on;"), 2)
        self.assertNotIn("proxy_set_header Authorization", config)
        self.assertNotIn("proxy_set_body", config)
        self.assertIn("proxy_next_upstream off;", config)
        with self.assertRaises(AssertionError):
            token_config("http://rauthy/auth/v1/oidc/token")
        with self.assertRaises(AssertionError):
            token_config("https://rauthy/unexpected")

    def test_only_generated_runtime_profile_is_edited(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            diag = Diagnostics(SimpleNamespace(WORK=root / "runtime"))
            original = Mock()
            with self.assertRaises(AssertionError):
                diag.catalog_run(
                    original, "docker", "run", "-v", str(root) + ":/etc/nginx/profile:ro"
                )
            original.assert_not_called()
            diag.catalog_run(original, "docker", "logs", "catalog")
            original.assert_called_once_with("docker", "logs", "catalog")


if __name__ == "__main__":
    unittest.main()

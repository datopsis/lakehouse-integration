"""Metadata logging excludes headers/body; owner sources stay immutable."""

import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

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
        self.assertIn("include /tmp/nginx-crypto/http.conf;", config)
        self.assertNotIn("ssl_protocols", config)
        self.assertNotIn("ssl_ciphers", config)
        # The read-only nginx image lacks writable default cache directories.
        # Cover every built-in temp family, including unused FastCGI/uWSGI/SCGI.
        temporary = dict(re.findall(r"(\w+)_temp_path\s+([^;]+);", config))
        self.assertEqual(set(temporary), {"client_body", "proxy", "fastcgi", "uwsgi", "scgi"})
        self.assertTrue(all(path.startswith("/tmp/") for path in temporary.values()))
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

    def test_observer_checks_process_and_config_before_registering_hostname(self):
        with tempfile.TemporaryDirectory() as work:
            events = []

            def run(*args):
                events.append("inspect" if "inspect" in args else "config_test")
                return json.dumps({"Running": True}) if "inspect" in args else ""

            common = SimpleNamespace(
                WORK=Path(work),
                NETWORK="mock",
                run=Mock(side_effect=run),
                host=Mock(side_effect=lambda *args: events.append("host")),
                wait=Mock(),
                save=Mock(),
            )
            fixture = SimpleNamespace(container=Mock(), leaf=Mock(), host=Mock())
            original_host = fixture.host
            fixture.container.side_effect = lambda *args, **kwargs: fixture.host(
                "observer", "observer"
            )
            provider = SimpleNamespace(
                ca=Path(work) / "ca.pem",
                discovery={"token_endpoint": "https://rauthy.idp.test:8443/auth/v1/oidc/token"},
            )
            diag = Diagnostics(common)
            with patch.dict(sys.modules, {"fixture": fixture}):
                self.assertEqual(
                    diag.endpoint(provider, 0), "https://d09-token:8443/auth/v1/oidc/token"
                )
                self.assertEqual(
                    diag.endpoint(provider, 1), "https://d09-token:8444/auth/v1/oidc/token"
                )
            original_host.assert_not_called()
            self.assertEqual(events, ["inspect", "config_test", "host"])
            common.host.assert_called_once_with("d09-token-observer", "d09-token")
            self.assertEqual(
                common.run.call_args.args,
                (
                    "docker",
                    "exec",
                    "d09-token-observer",
                    "nginx",
                    "-t",
                    "-c",
                    "/config/nginx.conf",
                ),
            )
            self.assertTrue(diag.started)

    def test_failed_process_or_config_retains_error_and_never_registers_hostname(self):
        for responses in (
            [json.dumps({"Running": False})],
            [json.dumps({"Running": True}), RuntimeError("nginx config failed")],
        ):
            with self.subTest(responses=responses), tempfile.TemporaryDirectory() as work:
                common = SimpleNamespace(
                    WORK=Path(work),
                    NETWORK="mock",
                    run=Mock(side_effect=responses),
                    host=Mock(),
                    wait=Mock(),
                    save=Mock(),
                    clean=lambda text: text,
                )
                fixture = SimpleNamespace(container=Mock(), leaf=Mock(), host=Mock())
                provider = SimpleNamespace(
                    ca="ca",
                    discovery={"token_endpoint": "https://rauthy.idp.test:8443/auth/v1/oidc/token"},
                )
                diag = Diagnostics(common)
                diag.logs = Mock(return_value=["nginx: startup failed"])
                with patch.dict(sys.modules, {"fixture": fixture}):
                    with self.assertRaises(RuntimeError) as first:
                        diag.endpoint(provider, 0)
                    with self.assertRaisesRegex(RuntimeError, re.escape(str(first.exception))):
                        diag.endpoint(provider, 1)
                common.host.assert_not_called()
                common.wait.assert_not_called()
                fixture.host.assert_not_called()
                fixture.container.assert_called_once()
                self.assertFalse(diag.started)
                self.assertEqual(diag.ports, [])
                self.assertEqual(
                    common.save.call_args.args,
                    (
                        "d09-token-observer-startup.json",
                        {"error": str(first.exception), "logs": ["nginx: startup failed"]},
                    ),
                )


if __name__ == "__main__":
    unittest.main()

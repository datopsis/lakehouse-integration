"""D09 renewal timing, server event provenance and secret-safe failure evidence."""

import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integration"))
import phase_d3 as d3  # noqa: E402
from phase_d09_trino import (  # noqa: E402
    CLIENT,
    EXCHANGE,
    TOKEN_EXCHANGE,
    Renewal,
    client_credentials_only,
    grant_events,
    observation_access,
    verify_renewal,
)

REST = "connector.name=iceberg\niceberg.catalog.type=rest\niceberg.rest-catalog.security=OAUTH2\n"


class TrinoRenewal(unittest.TestCase):
    def test_all_rest_catalogs_are_configured_and_other_catalogs_untouched(self):
        with tempfile.TemporaryDirectory() as work:
            directory = Path(work) / "trino-s2-batch/catalog"
            directory.mkdir(parents=True)

            def original_write(path, text):
                return path.write_text(text)

            module = SimpleNamespace(write=original_write)
            http = SimpleNamespace(json=Mock(return_value={"access_token_lifetime": 900}))
            provider = SimpleNamespace(http=http, base="https://idp", admin={})
            common = SimpleNamespace(WORK=Path(work), run=lambda *args: args[-1].read_text())
            renewal = Renewal(common)

            def original(catalog, key, tokens):
                for name in ("iceberg", "maintenance"):
                    module.write(directory / (name + ".properties"), REST + EXCHANGE + "=true\n")
                module.write(directory / "tpch.properties", "connector.name=tpch\n")
                return "sql", {"ready": True}

            result = renewal.start(module, original, SimpleNamespace(provider=provider), "key", {})
            self.assertEqual(result, ("sql", {"ready": True}))
            self.assertIs(module.write, original_write)  # D09's mutation scope ends at start().
            self.assertEqual(
                renewal.instances[0]["catalogs"], ["iceberg.properties", "maintenance.properties"]
            )
            for name in ("iceberg", "maintenance"):
                self.assertIn(
                    EXCHANGE + "=false\n", (directory / (name + ".properties")).read_text()
                )
            self.assertEqual((directory / "tpch.properties").read_text(), "connector.name=tpch\n")
        self.assertEqual(client_credentials_only("connector.name=tpch\n"), "connector.name=tpch\n")
        with self.assertRaises(AssertionError):
            client_credentials_only(REST + (EXCHANGE + "=true\n") * 2)

    def test_only_supervisor_key_gets_read_only_observation_access(self):
        keys = [
            {
                "name": "bakeoff",
                "access": [{"group": "Secrets", "access_rights": ["read", "update"]}],
            },
            {"name": "authz-reader", "access": [{"group": "Users", "access_rights": ["read"]}]},
        ]
        previous = copy.deepcopy(keys)
        observation_access(keys)
        self.assertEqual(keys[1], previous[1])
        self.assertEqual(
            keys[0]["access"][1:],
            [{"group": group, "access_rights": ["read"]} for group in ("Events", "Clients")],
        )
        with self.assertRaises(AssertionError):
            observation_access([])

    def test_rauthy_events_filter_other_clients_and_do_not_retain_raw_text(self):
        rows = [
            {
                "id": "before",
                "typ": "TokenIssued",
                "timestamp": 99,
                "text": CLIENT + " (client_credentials) ",
            },
            {
                "id": "other",
                "typ": "TokenIssued",
                "timestamp": 150,
                "text": "other (authorization_code) private@user",
            },
            {
                "id": "grant",
                "typ": "TokenIssued",
                "timestamp": 200,
                "text": CLIENT + " (client_credentials) ",
            },
        ]
        selected = grant_events(rows, 100)
        self.assertEqual(
            selected,
            [
                {
                    "id": "grant",
                    "timestamp_ms": 200,
                    "client": CLIENT,
                    "grant_type": "client_credentials",
                }
            ],
        )
        self.assertNotIn("private@user", json.dumps(selected))
        self.assertNotIn("text", selected[0])
        with self.assertRaises(AssertionError):
            grant_events([dict(rows[-1], text=CLIENT + " (SECRET_CANARY) ")], 100)

    def test_query_must_be_after_ttl_with_real_later_grant_and_exact_rows(self):
        events = [
            {"id": "first", "timestamp_ms": 1_000_000, "grant_type": "client_credentials"},
            {"id": "renewed", "timestamp_ms": 1_810_000, "grant_type": "client_credentials"},
        ]
        good = {"rows": [[2]]}
        self.assertEqual(verify_renewal(events, 900, 1_900_001, 1_900_100, good, []), [events[1]])
        for args in (
            (events, 900, 1_900_000, 1_900_100, good, []),  # At exp is not strictly after TTL.
            (events[:1], 900, 1_900_001, 1_900_100, good, []),
            (
                [events[0], dict(events[1], timestamp_ms=1_000_100)],
                900,
                1_900_001,
                1_900_100,
                good,
                [],
            ),
            (
                [events[0], dict(events[1], timestamp_ms=1_900_101)],
                900,
                1_900_001,
                1_900_100,
                good,
                [],
            ),
            (
                [events[0], dict(events[1], grant_type=TOKEN_EXCHANGE)],
                900,
                1_900_001,
                1_900_100,
                good,
                [],
            ),
            (events, 900, 1_900_001, 1_900_100, {"error": {"message": "403"}}, []),
            (events, 900, 1_900_001, 1_900_100, {"rows": [[3]]}, []),
            (events, 900, 1_900_001, 1_900_100, good, ["token-exchange 400"]),
        ):
            with self.subTest(args=args), self.assertRaises(AssertionError):
                verify_renewal(*args)

    def test_failed_measurement_error_body_is_saved_sanitized_even_if_all_fail(self):
        def clean(text):
            return text.replace("KNOWN_SECRET", "[REDACTED]")

        body = {
            "error": {
                "errorName": "GENERIC_INTERNAL_ERROR",
                "message": "403: KNOWN_SECRET Bearer unknown-value",
                "failureInfo": {"type": "RESTException", "cause": {"message": "catalog refused"}},
                "accessToken": "HIDDEN_TOKEN",
                "s3.secret-access-key": "HIDDEN_KEY",
            }
        }
        outcome = d3.measurement_outcome(lambda *args: body, "user", "SELECT count(*)", clean)
        self.assertFalse(outcome[1])
        c = SimpleNamespace(results={}, save=Mock())
        d3.retain_measurement_errors(c, "Trino", 1, [outcome] * 8, clean)
        c.save.assert_called_once()
        saved = c.results["measurement_errors"]
        self.assertEqual(len(saved), 8)
        self.assertEqual(
            saved[0]["response"]["error"]["failureInfo"]["cause"], {"message": "catalog refused"}
        )
        self.assertEqual(saved[0]["response"]["error"]["errorName"], "GENERIC_INTERNAL_ERROR")
        text = json.dumps(saved)
        for secret in ("KNOWN_SECRET", "unknown-value", "HIDDEN_TOKEN", "HIDDEN_KEY"):
            self.assertNotIn(secret, text)

        def transport_error(*args):
            raise OSError("transport failed")

        with self.assertRaises(OSError):
            d3.measurement_outcome(transport_error, "user", "SELECT count(*)", clean)


if __name__ == "__main__":
    unittest.main()

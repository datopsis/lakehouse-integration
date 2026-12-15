"""Secret rendering preserves catalog behavior and rejects property injection."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "integration"))
from trino_config import render_secrets  # noqa: E402


class TrinoSecretRendering(unittest.TestCase):
    def test_s3_and_oauth_values_are_resolved_without_changing_other_properties(self):
        text = (
            "s3.aws-access-key=${ENV:S3_ACCESS_KEY_ID}\n"
            "s3.aws-secret-key=${ENV:S3_SECRET_ACCESS_KEY}\n"
            "iceberg.rest-catalog.oauth2.credential=trino-catalog:${ENV:IDP_CLIENT_SECRET}\n"
            "iceberg.rest-catalog.vended-credentials-enabled=false\n"
            "parquet.writer.delta-length-byte-array-encoding-enabled=false\n"
        )
        values = {
            "S3_ACCESS_KEY_ID": "access",
            "S3_SECRET_ACCESS_KEY": "secret",
            "IDP_CLIENT_SECRET": "oauth",
        }
        expected = text
        for name, value in values.items():
            expected = expected.replace("${ENV:" + name + "}", value)
        self.assertEqual(render_secrets(text, values), expected)

    def test_missing_unknown_and_unsupported_placeholders_fail_closed(self):
        for text, values in (
            ("key=${ENV:IDP_CLIENT_SECRET}", {}),
            ("key=${ENV:PATH}", {"PATH": "x"}),
            ("key=${file:/secret}", {}),
            ("key=${ENV:broken}", {}),
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                render_secrets(text, values)

    def test_unsafe_values_are_rejected_without_leaking_them(self):
        for value in (
            "",
            "secret\nnew.property=true",
            "secret\r",
            "a\\b",
            "${ENV:PATH}",
            "x\x00",
            " x",
            None,
        ):
            with self.subTest(value=value), self.assertRaises(ValueError) as error:
                render_secrets("key=${ENV:IDP_CLIENT_SECRET}", {"IDP_CLIENT_SECRET": value})
            if value:
                self.assertNotIn(value, str(error.exception))

    def test_safe_tokens_and_catalogs_without_placeholders_remain_supported(self):
        self.assertEqual(
            render_secrets("key=${ENV:IDP_CLIENT_SECRET}", {"IDP_CLIENT_SECRET": "A09_-"}),
            "key=A09_-",
        )
        self.assertEqual(render_secrets("key=literal\n", {}), "key=literal\n")

"""Render only fixture-owned secrets into private, read-only Trino catalog files."""

import re

NAMES = {"S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY", "IDP_CLIENT_SECRET"}


def render_secrets(text, values):
    """No environment lookup, Java-properties escaping or recursive interpolation."""
    if not set(values) <= NAMES:
        raise ValueError("Unknown Trino fixture secret name")
    for value in values.values():
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
            raise ValueError("Trino fixture secrets must be nonempty properties-safe tokens")

    def substitute(match):
        name = match[1]
        if name not in values:
            raise ValueError("Missing Trino fixture secret: " + name)
        return values[name]

    rendered = re.sub(r"\$\{ENV:([A-Z][A-Z0-9_]*)\}", substitute, text)
    if "${" in rendered:
        raise ValueError("Unsupported Trino fixture interpolation")
    return rendered

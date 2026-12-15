"""Select only owner-locked Java variants; Java 27 is manual qualification only."""

import hashlib
import os
import subprocess
import sys


def selected_variant():
    variant = os.environ.get("TRINO_JAVA_VARIANT", "java25")
    if variant not in ("java25", "java27-qualification"):
        raise ValueError("Unknown Trino Java variant")
    if variant != "java25" and os.environ.get("PROFILE") != "pq-java27":
        raise ValueError("Java 27 requires the explicit non-required pq-java27 profile")
    return variant


def selected_lock_hash(source, variant):
    base = source / "artifacts/trino.lock.json"
    if variant == "java25":
        return hashlib.sha256(base.read_bytes()).hexdigest()
    if variant != "java27-qualification":
        raise ValueError("Unknown Trino Java variant")
    # Invoke the exact pinned owner's validator and canonicalization used by its
    # build script. It checks the overlay's base digest, release and both CPUs.
    script = (
        "import hashlib,json,sys; sys.path.insert(0,'scripts'); "
        "from artifacts import selected_lock; "
        "print(hashlib.sha256(json.dumps(selected_lock('java27-qualification'), "
        "sort_keys=True).encode()).hexdigest())"
    )
    value = subprocess.check_output([sys.executable, "-c", script], cwd=source, text=True).strip()
    if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("Owner returned an invalid selected lock digest")
    return value

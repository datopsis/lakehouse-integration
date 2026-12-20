"""Branch-only Phase D qualification pins layered over images.lock.json.

Used only by the on-demand phase-d1/d2/d3/d09 profiles. images.lock.json, the required
Integration job and nightly T13 are unchanged. Every overridden image still
passes the same strict provenance gate against its overridden exact SHA.
"""

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OVERRIDE = ROOT / "phase-d1.pins.json"
ALLOWED = {"seaweedfs-ubi"}


def overrides(path=OVERRIDE, pins=None, profile="phase-d1"):
    assert profile in ("phase-d1", "phase-d2", "phase-d3", "phase-d09"), (
        "unknown qualification profile"
    )
    allowed = (
        ALLOWED
        | {
            "phase-d1": set(),
            "phase-d2": {"datopsis-authz"},
            # D3 may add the reviewed trino-ubi client-keystore pin (coordinator option 1).
            "phase-d3": {"datopsis-authz", "trino-ubi"},
            "phase-d09": {"datopsis-authz", "trino-ubi"},
        }[profile]
    )
    if pins is None:
        pins = json.loads((ROOT / "images.lock.json").read_text())
    value = json.loads(Path(path).read_text())
    assert isinstance(value, dict), "Phase D pin overrides must be an object"
    assert set(value) <= allowed, "Unexpected Phase D override: " + ", ".join(set(value) - allowed)
    for repo, revision in value.items():
        assert isinstance(revision, str) and re.fullmatch(r"[0-9a-f]{40}", revision), repo
        assert revision != pins[repo], repo + " override equals the main pin"
    return value


def apply(pins, profile="phase-d1"):
    """Mutate the shared PINS dict in place so build and verify see one pin set."""
    changed = overrides(ROOT / (profile + ".pins.json"), pins=dict(pins), profile=profile)
    effective = {**pins, **changed}
    pins.update(changed)
    assert pins == effective
    return {"main": json.loads((ROOT / "images.lock.json").read_text()), "override": changed}


def main(command):
    sys.path.insert(0, str(ROOT / "integration"))
    import build

    profile = os.environ.get("PROFILE", "phase-d1")
    evidence = apply(build.PINS, profile=profile)
    build.REPORTS.mkdir(exist_ok=True)
    (build.REPORTS / (profile + "-pins.json")).write_text(
        json.dumps({**evidence, "effective": build.PINS}, indent=2) + "\n"
    )
    print(profile + " branch-only override:", json.dumps(evidence["override"]), flush=True)
    if command == "build":
        build.main()
    else:
        import verify

        assert verify.PINS is build.PINS
        verify.main()


if __name__ == "__main__":
    assert __debug__, "Assertions must be enabled"
    assert len(sys.argv) == 2 and sys.argv[1] in ("build", "verify"), sys.argv
    main(sys.argv[1])

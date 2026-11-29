"""Branch-only Phase D qualification pins layered over images.lock.json.

Used only by the on-demand phase-d1 profile. images.lock.json, the required
Integration job and nightly T13 are unchanged. Every overridden image still
passes the same strict provenance gate against its overridden exact SHA.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OVERRIDE = ROOT / "phase-d1.pins.json"
# Only storage carries an unmerged qualification commit in D1. Every other
# component stays at its reviewed main pin.
ALLOWED = {"seaweedfs-ubi"}


def overrides(path=OVERRIDE, pins=None):
    if pins is None:
        pins = json.loads((ROOT / "images.lock.json").read_text())
    value = json.loads(Path(path).read_text())
    assert isinstance(value, dict) and value, "Empty Phase D pin override"
    assert set(value) <= ALLOWED, "Unexpected Phase D override: " + ", ".join(set(value) - ALLOWED)
    for repo, revision in value.items():
        assert isinstance(revision, str) and re.fullmatch(r"[0-9a-f]{40}", revision), repo
        assert revision != pins[repo], repo + " override equals the main pin"
    return value


def apply(pins):
    """Mutate the shared PINS dict in place so build and verify see one pin set."""
    changed = overrides(pins=dict(pins))
    effective = {**pins, **changed}
    pins.update(changed)
    assert pins == effective
    return {"main": json.loads((ROOT / "images.lock.json").read_text()), "override": changed}


def main(command):
    sys.path.insert(0, str(ROOT / "integration"))
    import build

    evidence = apply(build.PINS)
    build.REPORTS.mkdir(exist_ok=True)
    (build.REPORTS / "phase-d1-pins.json").write_text(
        json.dumps({**evidence, "effective": build.PINS}, indent=2) + "\n"
    )
    print("Phase D1 branch-only override:", json.dumps(evidence["override"]), flush=True)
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

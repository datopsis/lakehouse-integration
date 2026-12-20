"""Privileged fixture observer, CI only; reads token directories without writing.

Known complete old/new bytes arrive over stdin after replacement. No token,
fingerprint, argv or environment dump is emitted. Never imports owner code.
"""

import json
import os
import sys
import threading
from pathlib import Path


def main(paths):
    assert os.environ.get("GITHUB_ACTIONS") == "true", "D09 runtime is CI only"
    stop = threading.Event()
    observed = {team: set() for team in paths}
    counts = {team: 0 for team in paths}
    errors = []

    def reader(team):
        path = Path(paths[team]) / "catalog.jwt"
        while not stop.is_set():
            try:
                with path.open("rb") as file:
                    meta = os.fstat(file.fileno())
                    value = file.read()
                if meta.st_uid != 10001 or meta.st_mode & 0o7777 != 0o400:
                    errors.append("unsafe_reader_metadata")
                observed[team].add(value)
                counts[team] += 1
            except OSError:
                errors.append("reader_open_failed")
            stop.wait(0.01)

    threads = [threading.Thread(target=reader, args=(team,)) for team in paths for _ in range(2)]
    for thread in threads:
        thread.start()
    try:
        expected = json.loads(sys.stdin.readline())
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=3)
    assert not errors, "D09 concurrent reader failure"
    for team in paths:
        assert observed[team] == {value.encode() for value in expected[team]}, (
            "partial or unexpected token"
        )
        assert counts[team] > 1
    print(json.dumps({"samples": counts, "whole_old_and_new_only": True, "readers_per_team": 2}))


if __name__ == "__main__":
    assert len(sys.argv) == 3
    main(dict(zip(("a", "b"), sys.argv[1:], strict=True)))

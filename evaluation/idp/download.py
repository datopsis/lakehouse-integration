"""Bounded acquisition of size/hash-locked artifacts; no mirrors or partial files."""

import hashlib
import http.client
import time
import urllib.error
import urllib.request
from pathlib import Path


def acquire(url, destination, size, sha256):
    if not isinstance(size, int) or size <= 0:
        raise ValueError("Artifact size must be a positive locked integer")
    destination = Path(destination)
    partial = destination.with_name(destination.name + ".partial")
    for attempt in range(3):
        try:
            digest = hashlib.sha256()
            received = 0
            with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as output:
                while block := response.read(1024 * 1024):
                    received += len(block)
                    if received > size:
                        raise ValueError("Artifact exceeds locked size")
                    digest.update(block)
                    output.write(block)
            if received != size or digest.hexdigest() != sha256:
                raise ValueError("Artifact size/SHA-256 mismatch")
            partial.replace(destination)
            return
        except urllib.error.HTTPError as error:
            if error.code != 429 and not 500 <= error.code < 600:
                raise
            if attempt == 2:
                raise
        except (urllib.error.URLError, ConnectionError, TimeoutError, http.client.IncompleteRead):
            if attempt == 2:
                raise
        finally:
            partial.unlink(missing_ok=True)
        time.sleep(2**attempt)

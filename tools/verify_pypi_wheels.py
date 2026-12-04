"""Wait for PyPI to serve the wheels produced by this release build."""

import argparse
import hashlib
import json
from pathlib import Path
import time
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import urlopen


def verify_public_wheels(version: str, dist: Path, timeout: float = 180) -> None:
    expected = {}
    for wheel in sorted(dist.glob("*.whl")):
        with wheel.open("rb") as stream:
            expected[wheel.name] = hashlib.file_digest(stream, "sha256").hexdigest()
    if not expected:
        raise ValueError(f"No release wheels found in {dist}")

    url = f"https://pypi.org/pypi/d810-ng/{quote(version, safe='')}/json"
    deadline = time.monotonic() + timeout
    while True:
        try:
            with urlopen(url, timeout=15) as response:
                published = {file["filename"]: file for file in json.load(response)["urls"]}
        except HTTPError as error:
            if error.code not in (404, 429) and error.code < 500:
                raise
            published = {}
        except (URLError, TimeoutError):
            published = {}

        missing = expected.keys() - published.keys()
        for name in expected.keys() & published.keys():
            file = published[name]
            if file["yanked"] or file["digests"]["sha256"] != expected[name]:
                raise ValueError(f"PyPI serves a yanked or mismatched wheel: {name}")
        if not missing:
            print(f"Verified {len(expected)} public PyPI wheels for d810-ng {version}")
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError(f"PyPI is missing release wheels: {', '.join(sorted(missing))}")
        time.sleep(min(10, remaining))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("dist", type=Path)
    args = parser.parse_args()
    try:
        verify_public_wheels(args.version, args.dist)
    except ValueError as error:
        raise SystemExit(str(error)) from error

"""Public, immutable source pins. Never uses user-provided network destinations."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from radar.model import digest

ROOT = Path(__file__).resolve().parents[1]
PINS = json.loads((ROOT / "fixtures/sources.json").read_bytes())["sources"]


def checked(folder: Path, name: str) -> bytes:
    (pin,) = [entry for entry in PINS if entry["file"] == name]
    raw = (folder / name).read_bytes()
    if digest(raw) != pin["sha256"]:
        raise ValueError("pinned source differs")
    return raw


def acquire(target: Path, schemas: bool) -> None:
    if target.resolve().is_relative_to(ROOT):
        raise ValueError("use a directory outside this repo")
    target.mkdir(exist_ok=True)
    with httpx.Client(timeout=60, trust_env=False) as web:
        for entry in PINS:
            name = entry["file"]
            if schemas and name not in ("schema.json", "definitions.json"):
                continue
            if (
                name != Path(name).name
                or urlsplit(entry["source"]).netloc not in ("curl.se", "raw.githubusercontent.com")
                or not entry["source"].startswith("https://")
            ):
                raise ValueError("invalid pinned source")
            path = target / name
            if not path.exists():
                raw = web.get(entry["source"]).raise_for_status().content
                if digest(raw) != entry["sha256"]:
                    raise ValueError("source changed")
                with path.open("xb") as file:
                    file.write(raw)
            checked(target, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--schemas-only", action="store_true")
    args = parser.parse_args()
    acquire(args.directory, args.schemas_only)

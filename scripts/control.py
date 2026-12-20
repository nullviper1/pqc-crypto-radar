"""Inert, single-role positive control for the read-only action."""

from pathlib import Path
from time import time

from radar.domain import example
from radar.model import Snapshot


def control(now: int) -> Snapshot:
    base = example(now)
    asset = base.assets[0].model_copy(update={"required": ["key_exchange"]})
    return Snapshot(
        as_of=now, revision=1, schema_version="1", assets=[asset], facts=[base.facts[0]]
    )


if __name__ == "__main__":
    with Path("inventory.json").open("xb") as fp:
        fp.write(control(int(time())).model_dump_json().encode())

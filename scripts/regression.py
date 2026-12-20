"""Controlled role-level checks. Separate from historical matching accuracy."""

import json
from typing import Any

from radar.domain import example
from radar.model import Snapshot
from radar.policy import review

from .sources import ROOT


def run_case(row: dict[str, Any]) -> dict[str, Any]:
    original = example()
    scope = original.assets[0].model_dump()
    scope["required"] = ["key_exchange"]
    scope["owner"] = row.get("owner", "payments")
    if "waiver" in row:
        scope["exceptions"] = {
            "key_exchange": {
                "ticket": "T-19",
                "owner": "payments",
                "until": original.as_of + row["waiver"],
            }
        }
    events = []
    if row["group"]:
        ev = original.facts[0].model_dump()
        ev.update(
            algorithm=row["group"],
            observed_at=original.as_of - row.get("age", 1),
            layer=row.get("layer", "observed"),
        )
        if ev["layer"] == "configured":
            ev["source"] = "configuration"
        if row.get("other"):
            ev["digest"] = "0" * 64
        events.append(ev)
        if "extra" in row:
            events.append(ev | {"algorithm": row["extra"]})
        if "configuration" in row:
            events.append(
                ev
                | {
                    "algorithm": row["configuration"],
                    "layer": "configured",
                    "source": "configuration",
                }
            )
    snapshot = Snapshot.model_validate(original.model_dump() | {"assets": [scope], "facts": events})
    result: dict[str, Any] = review(snapshot)["items"][0]
    return result


def cases() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = json.loads((ROOT / "fixtures/benchmark_data.json").read_bytes())
    return rows

"""Certificate identity across archived public bundles. No production readiness labels."""

from __future__ import annotations

import argparse
import json
import math
import platform
import re
import ssl
import sys
import tracemalloc
import warnings
from collections import Counter
from pathlib import Path
from statistics import median
from time import perf_counter_ns
from typing import Any

if __package__ in ("", None):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from radar.certificates import compare, inventory
from radar.domain import example
from radar.intake import Export, ingest
from radar.policy import review
from radar.report import cbom
from scripts.regression import cases, run_case
from scripts.sources import PINS, ROOT, checked
from scripts.validation import validate


def truth(raw: bytes) -> list[bytes]:
    blocks = re.findall(
        rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", raw, flags=re.DOTALL
    )
    return [ssl.PEM_cert_to_DER_cert(block.decode("ascii")) for block in blocks]


def counts(
    left: list[dict[str, str]],
    right: list[dict[str, str]],
    prior: list[bytes],
    later: list[bytes],
    field: str,
) -> Counter[str]:
    scores: Counter[str] = Counter()
    for i, row in enumerate(left):
        for j, col in enumerate(right):
            positive = prior[i] == later[j]
            joined = bool(row[field] and row[field] == col[field])
            scores[("tp" if positive else "fp") if joined else ("fn" if positive else "tn")] += 1
    return scores


def rates(c: Counter[str]) -> dict[str, Any]:
    tp, tn, fp, fn = (c[k] for k in ("tp", "tn", "fp", "fn"))
    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": round(tp / max(1, tp + fp), 6),
        "recall": round(tp / max(1, tp + fn), 6),
        "f1": round(2 * tp / max(1, 2 * tp + fp + fn), 6),
        "fpr": round(fp / max(1, fp + tn), 8),
    }


def summary(ns: list[int]) -> dict[str, Any]:
    return {
        "n": len(ns),
        "p50_ms": round(median(ns) / 1e6, 4),
        "p95_ms": round(sorted(ns)[math.ceil(0.95 * len(ns)) - 1] / 1e6, 4),
    }


def evaluate(folder: Path) -> dict[str, Any]:
    sets: dict[str, set[bytes]] = {"earlier": set(), "holdout": set()}
    splits = {
        name: {field: Counter[str]() for field in ("sha256", "subject", "name")} for name in sets
    }
    rows = []
    latency = []
    match = []
    warning_dates = []
    prev: list[dict[str, str]] = []
    prior: list[bytes] = []
    largest = b""
    for source in PINS:
        name = source["file"]
        split = source["split"]
        if split == "format":
            continue
        raw = checked(folder, name)
        largest = max(largest, raw, key=len)
        later = truth(raw)
        with warnings.catch_warnings(record=True) as captured:
            warnings.simplefilter("always")
            current = inventory(raw)
            if captured:
                warning_dates.append(name)
            for _ in range(3):
                start = perf_counter_ns()
                inventory(raw)
                latency.append(perf_counter_ns() - start)
            if len(current) != len(later) or not current:
                raise ValueError("unexpected parse count")
        sets[split].update(later)
        item: dict[str, Any] = {
            "file": name,
            "split": split,
            "rows": len(current),
            "unique": len(set(later)),
            "missing_common_name": sum(not c["name"] for c in current),
        }
        if prev:
            start = perf_counter_ns()
            diff = compare(prev, current)
            match.append(perf_counter_ns() - start)
            for field in splits[split]:
                splits[split][field].update(counts(prev, current, prior, later, field))
            item.update(
                {
                    k: len(diff[k])
                    for k in (
                        "added",
                        "removed",
                        "continuing",
                        "same_subject_distinct_certificates",
                    )
                }
            )
            if (item["added"], item["removed"], item["continuing"]) != (
                len(set(later) - set(prior)),
                len(set(prior) - set(later)),
                len(set(later) & set(prior)),
            ):
                raise ValueError("event count differs from reference")
        prior, prev = later, current
        rows.append(item)
    with warnings.catch_warnings(record=True):
        tracemalloc.start()
        inventory(largest)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
    formats = {}
    snapshot = example()
    for name in ("example.json", "kafka.json", "keycloak.json"):
        source_bytes = checked(folder, name)
        source_doc = json.loads(source_bytes)
        descriptor = Export(
            file=name,
            asset="workload",
            environment="lab",
            digest="0" * 64,
            source="code",
            provider="fixture",
            observed_at=snapshot.as_of,
        )
        facts = ingest(descriptor, source_bytes)
        asset = snapshot.assets[0].model_copy(
            update={
                "asset": "workload",
                "environment": "lab",
                "digest": "0" * 64,
                "required": ["application"],
            }
        )
        model = type(snapshot)(
            revision=1, schema_version="1", assets=[asset], as_of=snapshot.as_of, facts=facts
        )
        report = review(model)
        output = cbom(report)
        validate(folder, output)
        formats[name] = {
            "version": source_doc["specVersion"],
            "components": len(source_doc["components"]),
            "algorithm_rows": len(facts),
            "emitted": len(output["components"]),
            "decision": report["items"][0]["decision"],
        }
    labeled = cases()
    if any(
        (r["expected"], r["hybrid"]) != (run_case(r)["decision"], run_case(r)["hybrid_observed"])
        for r in labeled
    ):
        raise ValueError("regression mismatch")
    return {
        "platform": platform.system(),
        "python": platform.python_version(),
        "snapshots": rows,
        "certificate_observations": sum(x["rows"] for x in rows),
        "distinct_der": len(sets["earlier"] | sets["holdout"]),
        "shared_der": len(sets["earlier"] & sets["holdout"]),
        "holdout_der": len(sets["holdout"]),
        "warning_dates": warning_dates,
        "bundles": summary(latency),
        "diff": summary(match),
        "peak_python_bytes": peak,
        "joins": {
            key: {field: rates(c) for field, c in value.items()} for key, value in splits.items()
        },
        "cbom_imports": formats,
        "policy_regressions": len(labeled),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?", default=ROOT.parent / "pqc-data")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    data = json.dumps(evaluate(args.folder), indent=2, sort_keys=True)
    if args.write:
        (ROOT / "reports/benchmark.json").write_bytes((data + "\n").encode())
    print(data)

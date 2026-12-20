"""Validate the shipped results and replay the role-level controls."""

import argparse
import json
from io import BytesIO
from pathlib import Path

from pypdf import PdfReader

from radar.domain import example
from radar.policy import review
from radar.report import products

from .regression import cases, run_case
from .sources import PINS, ROOT
from .validation import validate


def require(ok: bool) -> None:
    if not ok:
        raise ValueError("sample, fixture or benchmark disagreement")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--schema", type=Path)
    args = parser.parse_args()
    folder = ROOT / "reports"
    sample = example()
    require(sample.model_dump() == json.loads((ROOT / "fixtures/sample.json").read_bytes()))
    generated = products(review(sample))
    for name, value in generated.items():
        saved = (folder / name).read_bytes()
        if name.endswith(".pdf"):
            for raw in (value, saved):
                doc = PdfReader(BytesIO(raw))
                require(len(doc.pages) == 1 and "7 / 12" in doc.pages[0].extract_text())
        elif name.endswith(".html"):
            require(value.decode().splitlines() == saved.decode().splitlines())
        else:
            require(json.loads(value) == json.loads(saved))
    if args.schema:
        validate(args.schema, json.loads(generated["cbom.json"]))
    benchmark = json.loads((folder / "benchmark.json").read_bytes())
    workload = json.loads((folder / "workload.json").read_bytes())
    require(workload["signed_import"]["n"] == workload["verified_report"]["n"] == 20)
    require(workload["facts"] == 2 * benchmark["snapshots"][0]["rows"])
    require(sum(f["emitted"] for f in benchmark["cbom_imports"].values()) == 34)
    require(
        all(
            f["algorithm_rows"] == f["emitted"] and f["decision"] == "hold"
            for f in benchmark["cbom_imports"].values()
        )
    )
    require(len(cases()) == benchmark["policy_regressions"] == 20)
    for row in cases():
        answer = run_case(row)
        require(
            answer["decision"] == row["expected"] and answer["hybrid_observed"] == row["hybrid"]
        )
    rows = benchmark["snapshots"]
    require([r["file"] for r in rows] == [r["file"] for r in PINS if r["split"] != "format"])
    require(sum(r["rows"] for r in rows) == benchmark["certificate_observations"])
    for split, scores in benchmark["joins"].items():
        pairs = sum(
            a["rows"] * b["rows"]
            for a, b in zip(rows[:-1], rows[1:], strict=True)
            if b["split"] == split
        )
        for group in scores.values():
            require(sum(group[x] for x in ["tp", "fp", "tn", "fn"]) == pairs)
        require(scores["sha256"]["fn"] == scores["sha256"]["fp"] == 0)
    print("Sample exports, benchmark totals and 20 policy cases verified.")


if __name__ == "__main__":
    main()

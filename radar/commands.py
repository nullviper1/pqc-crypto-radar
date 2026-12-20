"""Local-only inventory intake and reporting."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path
from typing import Any

from .domain import authenticate, example
from .intake import assemble, read
from .model import Snapshot, parse
from .policy import changes, review
from .report import products


def configure(commands: argparse._SubParsersAction[Any]) -> None:
    for op in ("prepare", "build", "sample", "diff", "verify", "rollover"):
        cmd = commands.add_parser(op)
        if op != "sample":
            cmd.add_argument("input", type=Path)
        if op in ("build", "sample"):
            cmd.add_argument("out", type=Path)
            cmd.add_argument("--fail-on-open", action="store_true")
            cmd.add_argument("--live", action="store_true")
        elif op in ("diff", "rollover"):
            cmd.add_argument("new", type=Path)
        elif op == "verify":
            cmd.add_argument("tenant")
            cmd.add_argument("project")
            cmd.add_argument("generation")
            cmd.add_argument("pin")
        elif op == "prepare":
            cmd.add_argument("--previous")
            cmd.add_argument("--acknowledge-scope-change", action="store_true")


def publish(target: Path, report: dict[str, Any]) -> None:
    if target.exists() or target.is_symlink():
        raise ValueError("choose an unused directory")
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        folder = Path(tmp) / "report"
        folder.mkdir(mode=0o700)
        for name, content in products(report).items():
            (folder / name).write_bytes(content)
        if target.exists():
            raise ValueError("output changed")
        folder.rename(target)


def execute(args: argparse.Namespace) -> None:
    import time

    if args.op == "rollover":
        from .certificates import compare, inventory

        print(json.dumps(compare(inventory(read(args.input)), inventory(read(args.new))), indent=2))
        return
    if args.op == "verify":
        record = parse(read(args.input))
        authenticate(record, args.pin, args.tenant, args.project, args.generation)
        print(
            json.dumps(
                {"signature": "valid", "review_current_at_issue": record["body"]["review_current"]}
            )
        )
        return
    if args.op == "prepare":
        print(
            json.dumps(
                {
                    "snapshot": assemble(args.input).model_dump(),
                    "previous": args.previous,
                    "acknowledge_scope_change": args.acknowledge_scope_change,
                }
            )
        )
        return
    if args.op == "diff":
        before = Snapshot.model_validate(parse(read(args.input)))
        after = Snapshot.model_validate(parse(read(args.new)))
        print(json.dumps(changes(review(before), review(after)), indent=2))
        return
    if args.op == "sample":
        snapshot = example()
    else:
        raw = parse(read(args.input))
        if "snapshot" in raw:
            from .domain import Import

            snapshot = Import.model_validate(raw).snapshot
        else:
            snapshot = Snapshot.model_validate(raw)
    result = review(snapshot, int(time.time()) if args.live else None)
    publish(args.out, result)
    print(json.dumps({k: v for k, v in result.items() if k != "items"}, sort_keys=True))
    if args.fail_on_open and result["attention"]:
        raise SystemExit(1)

"""Repeated signed HTTP review of a supplied historical CA inventory on a disposable service."""

import argparse
import json
import os
import secrets
import tempfile
from pathlib import Path
from time import perf_counter_ns, time

from radar.domain import authenticate
from radar.intake import Export, ingest
from radar.model import Asset, Snapshot, digest
from radar.service import Identity, client, generate

from .evaluate import summary
from .smoke import check, compose
from .sources import ROOT, checked


def measure(directory: Path) -> dict[str, object]:
    if not os.environ.get("COMPOSE_PROJECT_NAME", "").startswith("radar-check-"):
        raise ValueError("disposable Compose project required")

    def operator(op: str, *args: str) -> str:
        return compose("exec", "-T", "api", "crypto-radar", op, "/state/app.db", *args)

    generation = operator("info")
    pin = operator("pin")
    tenant = "study-" + secrets.token_hex(5)
    port = int(os.environ.get("APP_PORT", "8790"))
    name = "2025-11-04.pem"
    source = checked(directory, name)
    now = int(time())
    certs = ingest(
        Export(
            source="certificate",
            asset="ca",
            environment="archive",
            digest=digest(source),
            provider="archive",
            file=name,
            observed_at=now,
        ),
        source,
    )
    asset = Asset(
        asset="ca",
        environment="archive",
        digest=digest(source),
        owner="lab",
        critical=False,
        supplier=False,
        retention_months=0,
        lead_months=1,
        required=["certificate_key", "certificate_signature"],
    )
    imports = []
    reports = []
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / "key"
        operator("enroll", tenant, "bench", "importer", "study", generate(key))
        who = Identity(actor="bench", tenant=tenant)
        ref = None
        for revision in range(1, 21):
            model = Snapshot(
                revision=revision, schema_version="1", as_of=now, assets=[asset], facts=certs
            )
            payload = {"snapshot": model.model_dump(), "previous": ref}
            start = perf_counter_ns()
            result = client(port, who, key, generation, "import", payload)
            imports.append(perf_counter_ns() - start)
            check(result["decision"] == "imported")
            ref = result["reference"]
            start = perf_counter_ns()
            record = client(port, who, key, generation, "report", {})
            authenticate(record, pin, tenant, "study", generation)
            reports.append(perf_counter_ns() - start)
            summary_record = record["body"]["snapshot"]
            check(
                summary_record["revision"] == revision and summary_record["counts"] == {"review": 2}
            )
            check(sum(len(item["evidence"]) for item in summary_record["items"]) == len(certs))
    return {
        "archive": name,
        "facts": len(certs),
        "signed_import": summary(imports),
        "verified_report": summary(reports),
        "review_roles_per_report": 2,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    output = json.dumps(measure(args.data), indent=2, sort_keys=True)
    if args.write:
        (ROOT / "reports/workload.json").write_bytes((output + "\n").encode())
    print(output)

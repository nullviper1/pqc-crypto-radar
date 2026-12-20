"""Exercise the running service in a dedicated disposable Compose project."""

import os
import secrets
import subprocess  # nosec B404
import tempfile
from pathlib import Path
from typing import Any

from radar.service import Identity, client, generate


def compose(*args: str) -> str:
    command = ["docker", "compose", *args]
    raw = subprocess.check_output(command, timeout=150, text=True)  # nosec B603
    return raw.strip()


def check(ok: bool) -> None:
    if not ok:
        raise RuntimeError("service decision mismatch")


def main() -> None:
    if not os.environ.get("COMPOSE_PROJECT_NAME", "").startswith("radar-check-"):
        raise SystemExit("Choose a disposable radar-check- project")

    def operator(op: str, *args: str) -> str:
        return compose("exec", "-T", "api", "crypto-radar", op, "/state/app.db", *args)

    generation = operator("info")
    tenant = "test-" + secrets.token_hex(4)
    port = int(os.environ.get("APP_PORT", "8790"))
    with tempfile.TemporaryDirectory() as tmp:

        def enroll(role: str) -> None:
            operator("enroll", tenant, role, role, "support", generate(Path(tmp) / role))

        def call(actor: str, op: str, /, **kw: Any) -> dict[str, Any]:
            return client(
                port, Identity(tenant=tenant, actor=actor), Path(tmp) / actor, generation, op, kw
            )

        from time import time

        from radar.domain import authenticate, example
        from radar.model import Snapshot

        for role in ["admin", "importer", "reader", "reviewer"]:
            enroll(role)
        pin = operator("pin")
        now = int(time())
        sample = example(now)
        body = sample.model_dump()
        initial = call("importer", "import", snapshot=body, previous=None)
        check(initial["decision"] == "imported")
        first = call("reader", "report")
        authenticate(first, pin, tenant, "support", generation)
        check(first["body"]["snapshot"]["attention"] == 11)
        check(
            call(
                "reviewer",
                "approve",
                reference=first["reference"],
                assessment=first["body"]["assessment"],
            )["decision"]
            == "held"
        )
        compose("up", "-d", "--force-recreate", "--no-build", "--wait", "--wait-timeout", "100")
        check(call("importer", "import", snapshot=body, previous=None)["decision"] == "duplicate")
        single = Snapshot(
            revision=2,
            schema_version="1",
            assets=[sample.assets[0]],
            facts=list(sample.facts[:3]),
            as_of=now,
        )
        check(
            call("importer", "import", snapshot=single.model_dump(), previous=initial["reference"])[
                "decision"
            ]
            == "scope_change"
        )
        second = call(
            "importer",
            "import",
            snapshot=single.model_dump(),
            previous=initial["reference"],
            acknowledge_scope_change=True,
        )
        check(second["decision"] == "imported" and bool(second["changes"]))
        record = call("reviewer", "report")
        check(
            call(
                "reviewer",
                "approve",
                reference=second["reference"],
                assessment=record["body"]["assessment"],
            )["decision"]
            == "approved"
        )
        check(call("reader", "metrics")["review_current"] is True)
        check(call("admin", "revoke", actor="reviewer")["decision"] == "revoked")
        check(call("reader", "metrics")["review_current"] is False)
        backup = "/state/" + tenant + ".backup"
        restored = "/state/" + tenant + ".recovered"
        operator("backup", backup)
        check(
            compose("exec", "-T", "api", "crypto-radar", "restore", restored, backup) != generation
        )
        check(compose("exec", "-T", "api", "crypto-radar", "pin", restored) != pin)
        check(call("admin", "withdraw", reference=second["reference"])["decision"] == "withdrawn")
        check(call("reader", "report")["decision"] == "empty")
        print(
            "Verified signed register, held review, restart, approval, revocation, restore and withdrawal."
        )
        check(bool(call("admin", "audit")["events"]))


if __name__ == "__main__":
    main()

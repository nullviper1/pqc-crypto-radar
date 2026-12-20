"""Authenticated ledger of owner-scoped evidence revisions and signed review records."""

from __future__ import annotations

import sqlite3
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .model import DAY, Asset, Digest, Fact, Model, Role, Snapshot, canonical, digest
from .policy import changes, review

ROLES = {"reader", "admin", "importer", "reviewer"}
SCHEMA = """
CREATE TABLE registers(
 tenant TEXT NOT NULL, audience TEXT NOT NULL, revision INTEGER NOT NULL,
 stamp INTEGER NOT NULL, reference TEXT NOT NULL, actor TEXT NOT NULL,
 data BLOB, reviewer TEXT, approved TEXT, PRIMARY KEY(tenant,audience));
"""


class Reference(Model):
    reference: Digest


class Import(Model):
    previous: Digest | None
    snapshot: Snapshot
    acknowledge_scope_change: bool = False


def required_roles(snapshot: Snapshot) -> set[tuple[str, str, str]]:
    return {(*asset.identity, role) for asset in snapshot.assets for role in asset.required}


def watermarks(snapshot: Snapshot) -> dict[tuple[str, ...], int]:
    values: dict[tuple[str, ...], int] = {}
    for fact in snapshot.facts:
        stream = (*fact.identity, fact.digest, fact.source, fact.provider, fact.role, fact.layer)
        values[stream] = max(fact.observed_at, values.get(stream, 0))
    return values


class Decision(Reference):
    assessment: Digest


def reset_after_restore(db: sqlite3.Connection) -> None:
    db.execute("UPDATE registers SET data=NULL, reviewer=NULL,approved=NULL")


def assessment(report: dict[str, Any]) -> str:
    return digest(canonical({k: v for k, v in report.items() if k != "reviewed_at"}))


def message(body: dict[str, Any]) -> bytes:
    return b"pqc-crypto-radar/review/v1/" + canonical(body)


def authenticate(
    record: dict[str, Any], pin: str, tenant: str, project: str, generation: str
) -> None:
    body = record["body"]
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pin)).verify(
            bytes.fromhex(record["signature"]), message(body)
        )
    except InvalidSignature as error:
        raise ValueError("invalid record") from error
    if (body["tenant"], body["project"], body["generation"]) != (tenant, project, generation):
        raise ValueError("unexpected issuer scope")


def dispatch(
    db: sqlite3.Connection,
    user: sqlite3.Row,
    op: str,
    data: dict[str, Any],
    now: int,
    key: Ed25519PrivateKey,
    generation: str,
) -> dict[str, Any]:
    tenant, project, actor, role = user["tenant"], user["audience"], user["actor"], user["role"]
    scope = (tenant, project)
    access = {"import": "importer", "approve": "reviewer", "withdraw": "admin"}
    if op not in {"report", "metrics"} and access.get(op) != role:
        return {"decision": "refused"}
    row = db.execute("SELECT * FROM registers WHERE tenant=? AND audience=?", scope).fetchone()
    ref = row["reference"] if row else None
    if op == "import":
        submission = Import.model_validate(data)
        snapshot = submission.snapshot
        body = canonical(snapshot.model_dump())
        target = digest(body)
        if target == ref and row and row["data"]:
            return {"decision": "duplicate", "reference": ref}
        if submission.previous != ref:
            return {"decision": "conflict", "reference": ref}
        if (
            row and (snapshot.revision <= row["revision"] or snapshot.as_of < row["stamp"])
        ) or snapshot.as_of > now:
            return {"decision": "rollback", "reference": ref}
        after = review(snapshot, now)
        delta = []
        if row and row["data"]:
            old = Snapshot.model_validate_json(row["data"])
            if (
                required_roles(old) - required_roles(snapshot)
                and not submission.acknowledge_scope_change
            ):
                return {"decision": "scope_change", "reference": ref}
            prior = watermarks(old)
            if any(stamp < prior.get(stream, 0) for stream, stamp in watermarks(snapshot).items()):
                return {"decision": "rollback", "reference": ref}
            delta = changes(review(old, now), after)
        db.execute(
            "INSERT OR REPLACE INTO registers(tenant,audience,revision,stamp,reference,actor,data) VALUES(?,?,?,?,?,?,?)",
            (*scope, snapshot.revision, snapshot.as_of, target, actor, body),
        )
        return {
            "decision": "imported",
            "reference": target,
            "changes": delta,
            "attention": after["attention"],
        }
    if not row or not row["data"]:
        return {"decision": "empty", "reference": ref}
    if op == "withdraw":
        if Reference.model_validate(data).reference != ref:
            return {"decision": "conflict", "reference": ref}
        db.execute(
            "UPDATE registers SET data=NULL,reviewer=NULL,approved=NULL WHERE tenant=? AND audience=?",
            scope,
        )
        return {"decision": "withdrawn", "reference": ref}
    report = review(Snapshot.model_validate_json(row["data"]), now)
    expected = assessment(report)

    def active(person: str | None) -> bool:
        return bool(
            person
            and db.execute(
                "SELECT 1 FROM identities WHERE tenant=? AND audience=? AND actor=? AND active=1",
                (*scope, person),
            ).fetchone()
        )

    current = active(row["actor"])
    if op == "approve":
        claim = Decision.model_validate(data)
        if claim.reference != ref or claim.assessment != expected:
            return {"decision": "conflict", "reference": ref}
        if not current or report["counts"].get("hold", 0) or report["counts"].get("review", 0):
            return {"decision": "held", "reference": ref}
        db.execute(
            "UPDATE registers SET reviewer=?, approved=? WHERE tenant=? AND audience=?",
            (actor, expected, *scope),
        )
        return {"decision": "approved", "reference": ref}
    ok = current and row["approved"] == expected and active(row["reviewer"])
    if op == "metrics":
        return {
            "decision": "metrics",
            "reference": ref,
            "review_current": ok,
            **{
                name: report[name]
                for name in ("counts", "assets", "evidenced", "required", "attention", "duplicates")
            },
        }
    record = {
        "tenant": tenant,
        "project": project,
        "generation": generation,
        "reference": ref,
        "assessment": expected,
        "snapshot": report,
        "review_current": ok,
        "importer_active": current,
        "reviewer": row["reviewer"] if ok else None,
    }
    return {
        "decision": "report",
        "reference": ref,
        "body": record,
        "signature": key.sign(message(record)).hex(),
    }


def example(now: int = 1796299200) -> Snapshot:
    assets = []
    facts = []
    for i, (name, owner, group) in enumerate(
        [
            ("payouts", "payments", "X25519MLKEM768"),
            ("support", "service-desk", "X25519"),
            ("ledger", None, "X25519MLKEM768"),
            ("gateway", "edge", "X25519MLKEM768"),
        ]
    ):
        build = digest(name.encode())
        assets.append(
            Asset(
                asset=name,
                environment="prod",
                owner=owner,
                digest=build,
                required=["key_exchange", "certificate_signature", "certificate_key"],
                critical=i == 0,
                supplier=i == 1,
                retention_months=84 if i == 0 else 6,
                lead_months=4,
            )
        )
        shared = dict(asset=name, environment="prod", provider="sample", digest=build)
        facts.append(
            Fact(
                **shared,
                evidence=digest((name + "-tls").encode()),
                observed_at=now - 60,
                source="tls",
                role="key_exchange",
                layer="supported" if i == 2 else "observed",
                algorithm=group,
            )
        )
        if i == 3:
            facts.append(
                Fact(
                    **shared,
                    evidence=digest(b"alternate"),
                    observed_at=now - 50,
                    source="tls",
                    role="key_exchange",
                    layer="observed",
                    algorithm="X25519",
                )
            )
        fields: list[tuple[Role, str]] = [
            ("certificate_key", "RSA-2048"),
            ("certificate_signature", "ECDSA-SHA256"),
        ]
        for field, algorithm in fields:
            if i == 2:
                continue
            facts.append(
                Fact(
                    **shared,
                    source="certificate",
                    role=field,
                    layer="configured",
                    algorithm=algorithm,
                    evidence=digest((name + "-pem").encode()),
                    certificate=digest(("cert-" + name).encode()),
                    observed_at=now - (35 * DAY if i == 1 else DAY),
                )
            )
    return Snapshot(schema_version="1", revision=1, as_of=now, assets=assets, facts=facts)


def demo() -> None:
    result = review(example())
    print("Deployment roles", result["required"], "with current evidence", result["evidenced"])
    print("Observed hybrid on", result["hybrid_assets"], "of", result["assets"], "assets")
    for item in result["items"]:
        print(item["asset"], item["role"], item["decision"], item["risk"])

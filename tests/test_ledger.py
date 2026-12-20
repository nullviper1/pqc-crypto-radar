from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier
from typing import Any

import pytest
from fastapi.testclient import TestClient

from radar.domain import authenticate, example
from radar.model import DAY, Snapshot
from radar.service import Call, Service, make_app, open_db, provision
from scripts.control import control
from tests import test_service
from tests.test_service import Session

original = test_service.session


@pytest.fixture
def s(original: Session) -> Session:
    for actor in ["reader", "reviewer", "importer"]:
        original.enroll(actor, actor)
    return original


def request(
    s: Session, op: str, actor: str = "reader", status: int = 200, **data: Any
) -> dict[str, Any]:
    return s.post("call", s.authorize(op, data, actor=actor), status)


def load(
    s: Session, snapshot: Snapshot, previous: str | None = None, **extra: Any
) -> dict[str, Any]:
    return request(
        s, "import", "importer", snapshot=snapshot.model_dump(), previous=previous, **extra
    )


def approve(s: Session) -> dict[str, Any]:
    body = request(s, "report")["body"]
    return request(
        s, "approve", "reviewer", reference=body["reference"], assessment=body["assessment"]
    )


@pytest.mark.parametrize("person", ["reviewer", "importer"])
def test_live_review(s: Session, person: str) -> None:
    item = control(s.clock.now)
    assert load(s, item)["decision"] == "imported"
    assert load(s, item)["decision"] == "duplicate"
    assert approve(s)["decision"] == "approved"
    issued = request(s, "report")
    args = (
        s.store.signer.public_key().public_bytes_raw().hex(),
        "north",
        "staff",
        s.store.generation,
    )
    authenticate(issued, *args)
    assert issued["body"]["review_current"]
    with pytest.raises(ValueError):
        authenticate(issued, *args[:-1], "replaced")
    issued["body"]["tenant"] = "other"
    with pytest.raises(ValueError):
        authenticate(issued, *args)
    assert s.post("call", s.authorize("revoke", {"actor": person}))["decision"] == "revoked"
    assert not request(s, "metrics")["review_current"]
    if person == "importer":
        assert approve(s)["decision"] == "held"


def test_cross_scope_and_replay(s: Session) -> None:
    s.enroll("other", "reader", "south")
    assert request(s, "report")["decision"] == "empty"
    record = example(s.clock.now)
    submission = {"snapshot": record.model_dump(), "previous": None}
    cmd = s.authorize("import", submission, actor="importer")
    assert s.post("call", cmd)["decision"] == "imported"
    s.post("call", cmd, 403)
    response = s.post("call", s.authorize("report", {}, actor="other", tenant="south"))
    assert response == {"decision": "empty", "reference": None}
    assert approve(s)["decision"] == "held"
    assert request(s, "metrics")["attention"] == 11
    request(s, "import", "ops", 403, **submission)
    request(s, "withdraw", "reviewer", 403)
    request(s, "approve", "importer", 403)


def test_asset_and_revision_fences(s: Session) -> None:
    now = s.clock.now
    initial = example(now)
    current = load(s, initial)["reference"]
    next_one = control(now).model_copy(update={"revision": 2})
    assert load(s, next_one)["decision"] == "conflict"
    assert load(s, next_one, current)["decision"] == "scope_change"
    assert load(s, example(now + 1), current)["decision"] == "rollback"
    stale = initial.model_dump()
    stale["revision"] = 2
    stale["facts"][0]["observed_at"] -= 1
    assert load(s, Snapshot.model_validate(stale), current)["decision"] == "rollback"
    old = request(s, "report")["body"]
    result = load(s, next_one, current, acknowledge_scope_change=True)
    assert result["decision"] == "imported" and len(result["changes"]) == 11
    assert (
        request(s, "approve", "reviewer", reference=current, assessment=old["assessment"])[
            "decision"
        ]
        == "conflict"
    )
    assert request(s, "withdraw", "ops", reference=current)["decision"] == "conflict"
    assert request(s, "withdraw", "ops", reference=result["reference"])["decision"] == "withdrawn"
    assert request(s, "metrics")["decision"] == "empty"
    assert load(s, initial, result["reference"])["decision"] == "rollback"


def test_concurrent_snapshot_writers(s: Session) -> None:
    sample = control(s.clock.now)
    ref = load(s, sample)["reference"]
    barrier = Barrier(2)
    calls = [
        s.authorize(
            "import",
            {"snapshot": sample.model_dump() | {"revision": revision}, "previous": ref},
            actor="importer",
        )
        for revision in (2, 3)
    ]

    def submit(cmd: Call) -> str:
        barrier.wait(timeout=10)
        return str(s.post("call", cmd)["decision"])

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(submit, calls)) == ["conflict", "imported"]
    with closing(open_db(s.store.path)) as db:
        assert db.execute("SELECT count(*) FROM registers").fetchone()[0] == 1


def test_approval_expires(s: Session) -> None:
    load(s, control(s.clock.now))
    assert approve(s)["decision"] == "approved"
    s.clock.now += DAY * 30
    assert not request(s, "metrics")["review_current"]
    assert approve(s)["decision"] == "held"


def test_recovery(s: Session) -> None:
    snap = control(s.clock.now)
    ref = load(s, snap)["reference"]
    assert approve(s)["decision"] == "approved"
    old = s.authorize("report", actor="reader")
    backup = s.root / "copy.db"
    backup.touch()
    with closing(open_db(s.store.path)) as src, closing(open_db(backup)) as dst:
        src.backup(dst)
    dest = s.root / "recovery.db"
    generation = provision(dest, backup)
    service = Service(dest, s.clock)
    assert generation != s.store.generation
    assert service.signer.public_key() != s.store.signer.public_key()
    with TestClient(make_app(service)) as api:
        fresh = Session(api, s.clock, service, s.root)
        fresh.post("call", old, 403)
        fresh.enroll("new", "importer")
        command = request(fresh, "report", "new")
        assert command == {"decision": "empty", "reference": ref}
        assert (
            request(fresh, "import", "new", snapshot=snap.model_dump(), previous=ref)["decision"]
            == "rollback"
        )
        assert (
            request(
                fresh, "import", "new", snapshot=snap.model_dump() | {"revision": 2}, previous=ref
            )["decision"]
            == "imported"
        )
        assert not request(fresh, "metrics", "new")["review_current"]

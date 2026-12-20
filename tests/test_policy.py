from typing import Any

import pytest
from pydantic import ValidationError

from radar.domain import example
from radar.model import DAY, Asset, Fact, Snapshot
from radar.policy import changes, family, review
from scripts.regression import cases, run_case


@pytest.mark.parametrize("row", cases(), ids=[row["label"] for row in cases()])
def test_decisions(row: dict[str, Any]) -> None:
    result = run_case(row)
    assert result["decision"] == row["expected"]
    assert result["hybrid_observed"] == row["hybrid"]
    assert 0 <= result["risk"] <= 100 and result["next"]
    if result["decision"] == "hold":
        assert result["risk"] >= 20


@pytest.mark.parametrize(
    "field", ["unknown", "future", "other", "duplicate", "waiver", "role", "missing", "layer"]
)
def test_bad_snapshot(field: str) -> None:
    raw = example().model_dump()
    if field == "unknown":
        raw["schema_version"] = "2"
    elif field == "future":
        raw["facts"][0]["observed_at"] = raw["as_of"] + 1
    elif field == "other":
        raw["facts"][0]["environment"] = "canary"
    elif field == "duplicate":
        raw["assets"].append(raw["assets"][0])
    elif field == "waiver":
        raw["assets"][0]["exceptions"] = {
            "key_exchange": {"ticket": "T1", "owner": "r", "until": raw["as_of"] + 91 * DAY}
        }
    elif field == "role":
        raw["assets"][0]["required"].append("key_exchange")
    elif field == "layer":
        raw["facts"][0]["source"] = "certificate"
    else:
        raw["assets"] = []
    with pytest.raises(ValidationError):
        Snapshot.model_validate(raw)


def test_versioned_roles_and_joins() -> None:
    a = example()
    b = review(a)
    assert b["evidenced"] == 7 and b["required"] == 12
    assert b["hybrid_assets"] == 2
    assert not any(x["hybrid_observed"] for x in b["items"] if x["role"] != "key_exchange")
    assert not changes(b, b)
    late = review(a, a.as_of + 31 * DAY)
    assert late["evidenced"] == late["hybrid_assets"] == 0
    assert len(changes(b, late)) >= 7
    with pytest.raises(ValueError):
        review(a, a.as_of - 1)
    dupe = a.model_copy(update={"facts": a.facts * 2})
    assert review(dupe)["duplicates"] == len(a.facts)
    assert review(dupe)["items"] == b["items"]


def test_multiple_roots_and_deployments() -> None:
    a = example()
    assets = [
        a.assets[0],
        Asset.model_validate(a.assets[0].model_dump() | {"environment": "staging"}),
    ]
    other = Fact.model_validate(
        a.facts[1].model_dump() | {"algorithm": "EC-secp256r1", "certificate": "1" * 64}
    )
    b = review(
        Snapshot(
            schema_version="1",
            revision=1,
            assets=assets,
            facts=a.facts[:3] + [other],
            as_of=a.as_of,
        )
    )
    assert all(r["decision"] == "hold" for r in b["items"] if r["environment"] == "staging")
    row = next(
        r for r in b["items"] if r["environment"] == "prod" and r["role"] == "certificate_key"
    )
    assert "multiple_certificates" in row["reasons"]
    assert len(row["evidence"]) == 2


def test_no_inferred_negotiation() -> None:
    assert family("TLS_AES_128_GCM_SHA256", "cipher") == "cipher"
    assert family("TLS_UNKNOWN", "cipher") == "unclassified"
    assert family("ML-KEM-768", "application") == "new_standard"
    assert family("ML-DSA-65", "application") == "new_standard"
    assert family("ML-KEM-768", "certificate_signature") == "unclassified"
    assert family("X25519MLKEM768", "application") != "hybrid"
    assert family("AES128", "application") == "other"
    assert family("openssl", "provider") == "provider"

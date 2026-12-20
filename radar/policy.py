"""Group within one asset, one deployment and one cryptographic purpose."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from itertools import chain
from typing import Any

from .model import DAY, Asset, Fact, Role, Snapshot, canonical, digest

RULES = {
    "R1": "Plan transition for a recorded public-key dependency",
    "R2": "Reconcile incompatible, mixed or expired evidence",
    "R3": "Assign an accountable owner or renew a lapsed decision",
    "R4": "Obtain recent role-specific evidence for the target deployment",
    "R5": "Confirm handling of long retention, lead time or a supplier dependency",
}
WEIGHTS = {"R1": 30, "R2": 30, "R3": 20, "R4": 40, "R5": 15}
HYBRID = {"X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024"}
CLASSIC = re.compile(
    r"^(?:RSA|RSASSA|ECDSA|ECDHE?|EC|DH|DHE|DSA|ED25519|ED448|EDDSA|X25519|X448|SECP(?:256R1|384R1|521R1)|P-(?:256|384|521)|FFDHE[0-9]+)(?:$|[_ -]|[0-9])"
)


def family(algorithm: str, role: Role) -> str:
    name = algorithm.upper()
    if role == "provider":
        return "provider"
    if role == "cipher":
        return (
            "cipher"
            if name
            in {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}
            else "unclassified"
        )
    if role == "key_exchange" and name in HYBRID:
        return "hybrid"
    if role == "key_exchange" and not re.fullmatch(
        r"(?:X25519|X448|SECP(?:256R1|384R1|521R1)|P-(?:256|384|521)|FFDHE[0-9]+|ML-?KEM-?(512|768|1024))",
        name,
    ):
        return "unclassified"
    if CLASSIC.match(name):
        return "migration"
    if (role != "certificate_signature" and re.fullmatch(r"ML-?KEM-?(512|768|1024)", name)) or (
        role != "key_exchange" and re.fullmatch(r"ML-?DSA-?(44|65|87)", name)
    ):
        return "new_standard"
    if role == "application" and re.match(r"^(AES|SHA|HMAC|MGF|HKDF)", name):
        return "other"
    return "unclassified"


def assess(asset: Asset, role: Role, facts: list[Fact], start: int, now: int) -> dict[str, Any]:
    facts = sorted(facts, key=lambda f: (f.observed_at, f.evidence, f.algorithm, f.layer))
    fresh = [f for f in facts if f.digest == asset.digest and f.observed_at >= start]
    operational = role in ("key_exchange", "cipher")
    basis = [f for f in fresh if not operational or f.layer == "observed"]
    families = {family(f.algorithm, role) for f in basis}
    flags: dict[str, list[str]] = defaultdict(list)
    if not basis:
        flags["R4"].append("no_negotiated_evidence" if operational else "missing")
    if "unclassified" in families:
        flags["R4"].append("unclassified")
    if any(f.digest != asset.digest for f in facts):
        flags["R2"].append("other_build")
    if any(f.observed_at < start for f in facts):
        flags["R2"].append("stale")
    if role == "key_exchange" and len(families) > 1:
        flags["R2"].append("mixed_sessions")
    declared = {f.algorithm.upper() for f in fresh if f.layer == "configured"}
    observed = {f.algorithm.upper() for f in fresh if f.layer == "observed"}
    if operational and declared and observed - declared:
        flags["R2"].append("outside_configured_set")
    if role.startswith("certificate") and len({f.certificate for f in fresh}) > 1:
        flags["R2"].append("multiple_certificates")
    if role.startswith("certificate") and len({f.algorithm for f in fresh}) > 1:
        flags["R2"].append("different_certificate_algorithms")
    if "migration" in families:
        flags["R1"].append("transition_plan")
    if not asset.owner:
        flags["R3"].append("owner_missing")
    exception = asset.exceptions.get(role)
    if exception and exception.until <= now:
        flags["R3"].append("exception_expired")
    if exception and exception.owner != asset.owner:
        flags["R3"].append("exception_owner_changed")
    if flags and (
        asset.retention_months + asset.lead_months >= 60 or asset.supplier or asset.critical
    ):
        flags["R5"].append("extended_planning")
    if not asset.owner:
        state, next_step = "hold", "Assign an accountable service owner"
    elif "R4" in flags:
        state, next_step = "hold", "Collect fresh evidence for this role and build"
    elif "R2" in flags or "R3" in flags:
        state, next_step = "review", "Resolve discrepancy and refresh the evidence"
    elif "R1" in flags:
        state, next_step = "plan", "Schedule transition with the service team"
        if exception and exception.until > now:
            state, next_step = "exception", "Revisit the recorded exception before expiry"
    else:
        state, next_step = "recorded", "Retain scoped evidence and recheck at renewal"
    risk = min(
        100,
        sum(WEIGHTS[r] for r in flags)
        + (
            int(asset.critical) * 10 + int(asset.supplier) * 5 + min(asset.lead_months, 5)
            if flags
            else 0
        ),
    )
    return {
        "asset": asset.asset,
        "environment": asset.environment,
        "digest": asset.digest,
        "owner": asset.owner or "unassigned",
        "role": role,
        "required": role in asset.required,
        "decision": state,
        "next": next_step,
        "rules": sorted(flags),
        "reasons": sorted(chain.from_iterable(flags.values())),
        "risk": risk,
        "reference": digest(canonical([*asset.identity, role, asset.digest])),
        "latest": max((f.observed_at for f in basis), default=None),
        "families": sorted(families),
        "hybrid_observed": role == "key_exchange" and "hybrid" in families,
        "exception": exception.model_dump() if exception else None,
        "evidence": [f.model_dump() for f in facts],
    }


def review(snapshot: Snapshot, now: int | None = None) -> dict[str, Any]:
    end = snapshot.as_of if now is None else now
    if end < snapshot.as_of:
        raise ValueError("review clock precedes capture")
    groups: dict[tuple[str, str, Role], dict[bytes, Fact]] = defaultdict(dict)
    roles: dict[tuple[str, str], set[Role]] = defaultdict(set)
    for f in snapshot.facts:
        groups[(*f.identity, f.role)][canonical(f.model_dump())] = f
        roles[f.identity].add(f.role)
    items = []
    for asset in snapshot.assets:
        for role in sorted(set(asset.required) | roles[asset.identity]):
            facts = list(groups[(*asset.identity, role)].values())
            items.append(assess(asset, role, facts, end - DAY * snapshot.window_days, end))
    items.sort(key=lambda row: (-row["risk"], row["asset"], row["environment"], row["role"]))
    required = [row for row in items if row["required"]]
    return {
        "schema_version": "1",
        "as_of": snapshot.as_of,
        "reviewed_at": end,
        "revision": snapshot.revision,
        "window_days": snapshot.window_days,
        "reference": digest(canonical(snapshot.model_dump())),
        "assets": len(snapshot.assets),
        "required": len(required),
        "evidenced": sum(x["latest"] is not None for x in required),
        "duplicates": len(snapshot.facts) - sum(len(row["evidence"]) for row in items),
        "counts": dict(sorted(Counter(row["decision"] for row in items).items())),
        "attention": sum(row["decision"] in ("hold", "review", "plan") for row in items),
        "hybrid_assets": sum(row["hybrid_observed"] for row in items),
        "items": items,
    }


def changes(previous: dict[str, Any], current: dict[str, Any]) -> list[dict[str, Any]]:
    def index(report: dict[str, Any]) -> dict[tuple[str, str, str], dict[str, Any]]:
        return {(r["asset"], r["environment"], r["role"]): r for r in report["items"]}

    left, right = index(previous), index(current)
    return [
        {
            "asset": key[0],
            "environment": key[1],
            "role": key[2],
            "before": left.get(key, {}).get("decision"),
            "after": right.get(key, {}).get("decision"),
            "prior": digest(canonical(left[key])) if key in left else None,
            "current": digest(canonical(right[key])) if key in right else None,
        }
        for key in sorted(left.keys() | right.keys())
        if left.get(key) != right.get(key)
    ]

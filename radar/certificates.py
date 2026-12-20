"""Certificate transitions over supplied bundles. Subject strings are annotations only."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from .intake import cert_name, certificates, signature
from .model import digest


def inventory(raw: bytes) -> list[dict[str, str]]:
    rows = []
    for cert in certificates(raw):
        names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        label = names[0].value if names else None
        rows.append(
            {
                "sha256": cert.fingerprint(hashes.SHA256()).hex(),
                "subject": digest(cert.subject.public_bytes()),
                "name": digest(str(label).encode()) if label else "",
                "key": cert_name(cert),
                "signature": signature(cert),
            }
        )
    return rows


def compare(left: list[dict[str, str]], right: list[dict[str, str]]) -> dict[str, Any]:
    before = {c["sha256"] for c in left}
    after = {c["sha256"] for c in right}
    labels: dict[str, set[str]] = defaultdict(set)
    for c in left + right:
        labels[c["subject"]].add(c["sha256"])
    return {
        "continuing": sorted(before & after),
        "added": sorted(after - before),
        "removed": sorted(before - after),
        "same_subject_distinct_certificates": [
            sorted(values) for _, values in sorted(labels.items()) if len(values) > 1
        ],
        "repeated_rows": len(left) + len(right) - len(before) - len(after),
    }

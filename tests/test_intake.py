"""Generate only ephemeral local test certificates and a memory-only TLS handshake."""

from __future__ import annotations

import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.x509.oid import NameOID

from radar.certificates import compare, inventory
from radar.domain import example
from radar.intake import Export, assemble, certificates, components, ingest, read
from radar.model import Source, canonical
from radar.policy import review
from scripts.evaluate import counts, truth


def public(serial: int = 1) -> tuple[bytes, ed25519.Ed25519PrivateKey]:
    key = ed25519.Ed25519PrivateKey.generate()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "unit.invalid")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("unit.invalid")]), critical=False)
        .sign(key, None)
    )
    return cert.public_bytes(serialization.Encoding.PEM), key


def spec(source: Source = "certificate") -> Export:
    snap = example()
    return Export(
        file=source + ".txt",
        asset="payouts",
        environment="prod",
        source=source,
        provider="lab",
        digest=snap.assets[0].digest,
        observed_at=snap.as_of,
    )


def test_same_subject_reissue() -> None:
    a, _ = public()
    b, _ = public(2)
    left, right = inventory(a), inventory(b)
    result = compare(left + left, right)
    assert len(result["same_subject_distinct_certificates"]) == 1 and result["repeated_rows"] == 1
    assert len(result["added"]) == len(result["removed"]) == 1
    assert counts(left, right, truth(a), truth(b), "subject")["fp"] == 1
    assert counts(left, right, truth(a), truth(b), "sha256")["tn"] == 1
    key, signature = ingest(spec(), a)
    assert key.algorithm == "Ed25519" and signature.role == "certificate_signature"
    assert key.certificate == signature.certificate


def test_real_tls_boundary(tmp_path: Path) -> None:
    block, key = public()
    pub = tmp_path / "cert.pem"
    private = tmp_path / "local.key"
    pub.write_bytes(block)
    private.touch(mode=0o600)
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    with pytest.raises(ValueError):
        read(private)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        server.load_cert_chain(pub, private)
    finally:
        private.unlink()
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cadata=block.decode())
    client.minimum_version = ssl.TLSVersion.TLSv1_3
    cin, cout, sin, sout = (ssl.MemoryBIO() for _ in range(4))
    left = client.wrap_bio(cin, cout, server_hostname="unit.invalid")
    right = server.wrap_bio(sin, sout, server_side=True)
    for _ in range(10):
        for end, src, dst in [(left, cout, sin), (right, sout, cin)]:
            try:
                end.do_handshake()
            except ssl.SSLWantReadError:
                pass
            dst.write(src.read())
        if left.version() and right.version():
            break
    assert left.version() == right.version() == "TLSv1.3"
    suite = left.cipher()
    assert suite
    data = canonical({"cipher": suite[0]})
    assert all(f.role == "cipher" for f in ingest(spec("tls"), data))
    assert left.getpeercert(binary_form=True) == truth(block)[0]
    # There is no negotiated group in the cipher field.
    assert not any(f.role == "key_exchange" for f in ingest(spec("tls"), data))


def test_manifest(tmp_path: Path) -> None:
    snap = example()
    sample = spec("tls")
    (tmp_path / sample.file).write_text('{"group":"X25519","supported":["X25519MLKEM768"]}')
    config = spec("configuration")
    (tmp_path / config.file).write_text('{"role":"key_exchange","algorithms":["X25519MLKEM768"]}')
    pem = spec()
    block, _ = public()
    (tmp_path / pem.file).write_bytes(block)
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(
        canonical(
            {
                "schema_version": "1",
                "revision": 1,
                "as_of": snap.as_of,
                "assets": [snap.assets[0].model_dump()],
                "exports": [x.model_dump() for x in (sample, config, pem)],
            }
        )
    )
    doc = review(assemble(manifest))
    assert doc["evidenced"] == 3 and doc["hybrid_assets"] == 0
    item = next(x for x in doc["items"] if x["role"] == "key_exchange")
    assert item["decision"] == "review" and "outside_configured_set" in item["reasons"]


def bom(*rows: dict[str, Any]) -> bytes:
    return canonical({"specVersion": "1.7", "bomFormat": "CycloneDX", "components": rows})


def test_projection() -> None:
    data = bom(
        {
            "type": "cryptographic-asset",
            "name": "ECDSA",
            "cryptoProperties": {"assetType": "algorithm"},
        },
        {"type": "library", "name": "openssl", "version": "3.4.0"},
        {"type": "library", "name": "other"},
    )
    code = ingest(spec("code"), data)
    assert len(code) == 1 and code[0].algorithm == "ECDSA"
    rows = ingest(spec("image"), data)
    assert len(rows) == 2 and rows[1].algorithm == "openssl-3.4.0"
    assert all(r.layer == "declared" for r in rows)


@pytest.mark.parametrize(
    "doc",
    [
        b"{}",
        b"[]",
        b'{"a":1,"a":2}',
        bom({"components": [{}]}),
        bom({"privateKey": "redacted"}),
        bom({"cryptoProperties": {"relatedCryptoMaterialProperties": {"value": "excluded"}}}),
        bom({"name": "-----BEGIN PRIVATE KEY-----"}),
    ],
)
def test_closed_format(doc: bytes) -> None:
    with pytest.raises(ValueError):
        components(doc)


@pytest.mark.parametrize(
    "raw", [b"unknown", b"-----BEGIN PUBLIC KEY-----", b"\0", b"-----BEGIN PRIVATE KEY-----"]
)
def test_pem_guard(raw: bytes) -> None:
    with pytest.raises(ValueError):
        certificates(raw)


def test_reject_indirect_export(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        Export.model_validate(spec().model_dump() | {"file": "../other.pem"})
    with pytest.raises(ValueError):
        read(tmp_path)
    with pytest.raises(ValueError):
        ingest(spec("tls"), b'{"peer_ip":"192.0.2.1"}')

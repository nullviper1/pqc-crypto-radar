"""Local file adapters. Import only the inventory fields used in the report."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Literal

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from pydantic import Field

from .model import (
    Algorithm,
    Asset,
    Digest,
    Epoch,
    Fact,
    Label,
    Model,
    Snapshot,
    Source,
    digest,
    parse,
)


class Export(Model):
    file: Label
    asset: Label
    environment: Label
    provider: Label
    digest: Digest
    observed_at: Epoch
    source: Source


class Manifest(Model):
    schema_version: Literal["1"]
    revision: int
    as_of: Epoch
    window_days: int = 30
    assets: list[Asset] = Field(min_length=1, max_length=500)
    exports: list[Export] = Field(max_length=200)


class Session(Model):
    group: Algorithm | None = None
    cipher: Algorithm | None = None
    supported: list[Algorithm] = Field(default_factory=list, max_length=32)


class Configuration(Model):
    role: Literal["key_exchange", "application", "cipher"]
    algorithms: list[Algorithm] = Field(min_length=1, max_length=64)


def read(path: Path) -> bytes:
    if path.is_symlink() or path.is_junction() or not path.is_file():
        raise ValueError("expected regular file")
    with path.open("rb") as fp:
        raw = fp.read(8_388_609)
    if len(raw) > 8_388_608:
        raise ValueError("file exceeds limit")
    reject(raw)
    return raw


def reject(raw: bytes) -> None:
    if re.search(rb"-----BEGIN [^-]*PRIVATE KEY", raw, re.I) or b"\x00" in raw:
        raise ValueError("private or binary material is out of scope")


def cert_name(cert: x509.Certificate) -> str:
    if cert.public_key_algorithm_oid.dotted_string == "1.2.840.10040.4.1":
        return "DSA"
    try:
        key = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return "unknown"
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA-" + str(key.key_size)
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC-" + key.curve.name
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448"
    return "unknown"


def signature(cert: x509.Certificate) -> str:
    from cryptography.x509.oid import SignatureAlgorithmOID as OID

    oid = cert.signature_algorithm_oid
    family = next(
        (name.split("_")[0] for name, value in vars(OID).items() if value == oid), "unknown"
    )
    return family + "-" + oid.dotted_string


def certificates(raw: bytes) -> list[x509.Certificate]:
    reject(raw)
    if len(raw) > 8_388_608 or raw.count(b"-----BEGIN ") != raw.count(
        b"-----BEGIN CERTIFICATE-----"
    ):
        raise ValueError("a public PEM certificate bundle is required")
    result = x509.load_pem_x509_certificates(raw)
    if not 0 < len(result) <= 2500 or len(result) != raw.count(b"-----BEGIN "):
        raise ValueError("unreadable or oversized certificate set")
    return result


def reject_material(value: object) -> None:
    if isinstance(value, dict):
        if any(
            k.lower() in {"privatekey", "private_key", "secretkey", "secret_key", "password"}
            for k in value
        ):
            raise ValueError("secret-bearing field")
        if "relatedCryptoMaterialProperties" in value:
            material = value["relatedCryptoMaterialProperties"]
            if not isinstance(material, dict) or "value" in material:
                raise ValueError("unredacted material")
        for item in value.values():
            reject_material(item)
    elif isinstance(value, list):
        for item in value:
            reject_material(item)
    elif (
        isinstance(value, str) and "-----BEGIN" in value.upper() and "PRIVATE KEY" in value.upper()
    ):
        raise ValueError("key data")


def components(raw: bytes) -> list[dict[str, Any]]:
    obj = parse(raw)
    reject_material(obj)
    if any(
        isinstance(item, dict) and item.get("name") == "radar:snapshot"
        for item in obj.get("properties", [])
    ):
        raise ValueError("a historical evidence report cannot be re-imported as code declarations")
    if obj.get("bomFormat") != "CycloneDX" or obj.get("specVersion") not in ("1.6", "1.7"):
        raise ValueError("expected CycloneDX JSON 1.6 or 1.7")
    entries = obj.get("components")
    if (
        not isinstance(entries, list)
        or len(entries) > 20000
        or any(not isinstance(c, dict) for c in entries)
    ):
        raise ValueError("expected a flat component list")
    if any(c.get("components") for c in entries):
        raise ValueError("flatten nested components first")
    return entries


def ingest(spec: Export, raw: bytes) -> list[Fact]:
    reject(raw)
    base = spec.model_dump(exclude={"file"})
    base["evidence"] = digest(raw)
    facts = []
    if spec.source == "certificate":
        for cert in certificates(raw):
            fp = cert.fingerprint(hashes.SHA256()).hex()
            facts.extend(
                [
                    Fact(
                        **base,
                        layer="configured",
                        role="certificate_key",
                        algorithm=cert_name(cert),
                        certificate=fp,
                    ),
                    Fact(
                        **base,
                        layer="configured",
                        role="certificate_signature",
                        algorithm=signature(cert),
                        certificate=fp,
                    ),
                ]
            )
    elif spec.source in ("code", "image"):
        for c in components(raw):
            props = c.get("cryptoProperties", {})
            if not isinstance(props, dict):
                raise ValueError("invalid crypto projection")
            if c.get("type") == "cryptographic-asset" and props.get("assetType") == "algorithm":
                label = c.get("name")
                if not isinstance(label, str):
                    raise ValueError("missing algorithm")
                if label == "PRIVATE KEY":
                    label = "unknown"
                facts.append(Fact(**base, role="application", layer="declared", algorithm=label))
            elif (
                spec.source == "image"
                and c.get("type") == "library"
                and c.get("name")
                in {"libssl", "openssl", "libcrypto", "boringssl", "gnutls", "libssl3", "wolfssl"}
            ):
                facts.append(
                    Fact(
                        **base,
                        role="provider",
                        layer="declared",
                        algorithm=c["name"] + "-" + str(c.get("version", "unknown")),
                    )
                )
    else:
        for line in raw.splitlines():
            value = parse(line)
            if spec.source == "configuration":
                config = Configuration.model_validate(value)
                for name in config.algorithms:
                    facts.append(Fact(**base, role=config.role, layer="configured", algorithm=name))
            else:
                session = Session.model_validate(value)
                if session.group:
                    facts.append(
                        Fact(**base, role="key_exchange", layer="observed", algorithm=session.group)
                    )
                if session.cipher:
                    facts.append(
                        Fact(**base, role="cipher", layer="observed", algorithm=session.cipher)
                    )
                for name in session.supported:
                    facts.append(
                        Fact(**base, role="key_exchange", layer="supported", algorithm=name)
                    )
            if len(facts) > 5000:
                raise ValueError("too many facts")
    return facts


def assemble(manifest: Path) -> Snapshot:
    model = Manifest.model_validate(parse(read(manifest)))
    facts: list[Fact] = []
    total = 0
    for spec in model.exports:
        if (spec.asset, spec.environment) not in {
            a.identity for a in model.assets
        } or spec.observed_at > model.as_of:
            raise ValueError("export outside declared scope")
        path = manifest.parent / spec.file
        if spec.file.endswith(".") or path.is_reserved():
            raise ValueError("invalid export name")
        raw = read(path)
        total += len(raw)
        if total > 33_554_432:
            raise ValueError("import exceeds 32 MiB")
        facts.extend(ingest(spec, raw))
        if len(facts) > 5000:
            raise ValueError("too many facts")
    return Snapshot(**model.model_dump(exclude={"exports"}), facts=facts)

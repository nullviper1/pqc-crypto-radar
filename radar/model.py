"""Versioned inventory projection. Private keys and free-form log messages have no fields."""

from __future__ import annotations

import hashlib
import json
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

DAY = 86400
type Label = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")]
type Digest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
type Epoch = Annotated[int, Field(gt=0, le=253402300799)]
Role = Literal[
    "key_exchange", "certificate_key", "certificate_signature", "application", "provider", "cipher"
]
Layer = Literal["observed", "configured", "declared", "supported"]
Source = Literal["tls", "certificate", "code", "image", "configuration"]
type Algorithm = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._/+ ()-]{0,94}$")]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ExceptionRecord(Model):
    ticket: Label
    owner: Label
    until: Epoch


class Asset(Model):
    asset: Label
    environment: Label
    digest: Digest
    owner: Label | None
    critical: bool
    supplier: bool
    retention_months: int = Field(ge=0, le=1200)
    lead_months: int = Field(ge=0, le=240)
    required: list[Role] = Field(min_length=1, max_length=6)
    exceptions: dict[Role, ExceptionRecord] = Field(default_factory=dict)

    @property
    def identity(self) -> tuple[str, str]:
        return (self.asset, self.environment)

    @model_validator(mode="after")
    def distinct(self) -> Self:
        if len(set(self.required)) != len(self.required) or set(self.exceptions) - set(
            self.required
        ):
            raise ValueError("duplicate or undeclared role")
        return self


class Fact(Model):
    asset: Label
    environment: Label
    digest: Digest
    source: Source
    provider: Label
    evidence: Digest
    observed_at: Epoch
    role: Role
    layer: Layer
    algorithm: Algorithm
    certificate: Digest | None = None

    @property
    def identity(self) -> tuple[str, str]:
        return (self.asset, self.environment)

    @model_validator(mode="after")
    def validate_role(self) -> Self:
        if self.source == "tls":
            ok = self.role in ("key_exchange", "cipher") and self.layer in ("observed", "supported")
        elif self.source == "certificate":
            ok = (
                self.role in ("certificate_key", "certificate_signature")
                and self.layer == "configured"
            )
        elif self.source == "configuration":
            ok = self.layer == "configured" and self.role in (
                "application",
                "key_exchange",
                "cipher",
            )
        else:
            ok = self.layer == "declared" and self.role in ("application", "provider")
        if not ok or (self.source == "certificate") != (self.certificate is not None):
            raise ValueError("inconsistent source, role or evidence")
        return self


class Snapshot(Model):
    schema_version: Literal["1"]
    revision: int = Field(ge=1, le=2**31 - 1)
    as_of: Epoch
    window_days: int = Field(default=30, ge=1, le=90)
    assets: list[Asset] = Field(min_length=1, max_length=500)
    facts: list[Fact] = Field(max_length=5000)

    @model_validator(mode="after")
    def check(self) -> Self:
        keys = {a.identity for a in self.assets}
        if len(keys) != len(self.assets):
            raise ValueError("duplicate scope entry")
        if any(f.identity not in keys or f.observed_at > self.as_of for f in self.facts):
            raise ValueError("out of scope or future observation")
        if any(e.until > self.as_of + 90 * DAY for a in self.assets for e in a.exceptions.values()):
            raise ValueError("exception exceeds 90 days")
        return self


def canonical(obj: object) -> bytes:
    return json.dumps(
        obj, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode()


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("duplicate JSON keys")
    return out


def parse(raw: bytes) -> dict[str, Any]:
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise ValueError("object required")
    return data

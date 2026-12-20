import json
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from radar import cli, commands
from radar.domain import authenticate, example, message
from radar.model import canonical
from radar.policy import review
from radar.report import cbom, html_view
from tests.test_intake import public


def run(monkeypatch: pytest.MonkeyPatch, *args: object) -> None:
    monkeypatch.setattr(sys, "argv", ["crypto-radar", *map(str, args)])
    cli.main()


def test_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    doc = example()
    path = tmp_path / "source.json"
    path.write_text(doc.model_dump_json())
    target = tmp_path / "out"
    with pytest.raises(SystemExit) as res:
        run(monkeypatch, "build", path, target, "--fail-on-open")
    assert res.value.code == 1 and json.loads(capsys.readouterr().out)["attention"] == 11
    out = json.loads((target / "cbom.json").read_bytes())
    assert out == cbom(review(doc))
    assert len({c["bom-ref"] for c in out["components"]}) == len(out["components"])
    with pytest.raises(SystemExit) as err:
        run(monkeypatch, "build", path, target)
    assert err.value.code == 2
    run(monkeypatch, "diff", path, path)
    assert json.loads(capsys.readouterr().out) == []
    run(monkeypatch, "sample", tmp_path / "sample")
    assert (tmp_path / "sample/executive.pdf").read_bytes()[:4] == b"%PDF"
    assert "Open decisions" in html_view(review(doc))


def test_no_partial_publish(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def unavailable(obj: dict[str, Any]) -> dict[str, bytes]:
        raise OSError("no space")

    monkeypatch.setattr(commands, "products", unavailable)
    with pytest.raises(OSError):
        commands.publish(tmp_path / "out", review(example()))
    assert list(tmp_path.iterdir()) == []


def test_offline_commands(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    file = tmp_path / "cert.pem"
    file.write_bytes(public()[0])
    run(monkeypatch, "rollover", file, file)
    assert len(json.loads(capsys.readouterr().out)["continuing"]) == 1
    request = tmp_path / "manifest.json"
    request.write_bytes(canonical(example().model_dump(exclude={"facts"}) | {"exports": []}))
    run(monkeypatch, "prepare", request)
    assert json.loads(capsys.readouterr().out)["snapshot"]["facts"] == []
    body = {"tenant": "a", "project": "b", "generation": "c", "review_current": False}
    key = Ed25519PrivateKey.generate()
    pin = key.public_key().public_bytes_raw().hex()
    record = {"body": body, "signature": key.sign(message(body)).hex()}
    request.write_bytes(canonical(record))
    authenticate(record, pin, "a", "b", "c")
    run(monkeypatch, "verify", request, "a", "b", "c", pin)
    assert json.loads(capsys.readouterr().out)["signature"] == "valid"
    run(monkeypatch, "demo")
    assert "hybrid" in capsys.readouterr().out

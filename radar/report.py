"""Export aggregate and decision evidence without source text or credentials."""

import html
import json
from typing import Any


def render(title: str, rows: list[tuple[str, str]]) -> str:
    table = "".join(
        f"<tr><th scope='row'>{html.escape(k)}</th><td>{html.escape(v)}</td></tr>" for k, v in rows
    )
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title><style>
body{{background:#101010;color:#f6f6f6;font:1rem/1.5 system-ui;max-width:54rem;margin:7vh auto;padding:0 5vw}}
table{{border-collapse:collapse;width:100%}}th,td{{text-align:left;padding:1.1rem .6rem;border-bottom:1px solid #515151;overflow-wrap:anywhere}}
td{{font:1rem/1.6 monospace}}h1{{font-size:clamp(1.8rem,5vw,3rem);line-height:1.06}}
</style><main><h1>{html.escape(title)}</h1><table>{table}</table></main></html>"""


def sarif(name: str, decisions: list[dict[str, Any]], rules: dict[str, str]) -> dict[str, Any]:
    catalog = [{"id": key, "shortDescription": {"text": label}} for key, label in rules.items()]
    results = []
    for number, event in enumerate(decisions, 1):
        for code in event["rules"]:
            results.append(
                {
                    "ruleId": code,
                    "level": "warning",
                    "message": {"text": f"Decision {number}. {rules[code]}"},
                    "properties": {
                        "decision": event["decision"],
                        "risk": event["risk"],
                        "reference": event.get("reference", ""),
                    },
                }
            )
    return {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": name, "rules": catalog}}, "results": results}],
    }


def dump(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, sort_keys=True)


def cbom(report: dict[str, Any]) -> dict[str, Any]:
    from .model import DAY, canonical, digest

    assets = []
    for item in report["items"]:
        for f in item["evidence"]:
            if f["role"] == "provider":
                continue
            current = (
                f["digest"] == item["digest"]
                and f["observed_at"] >= report["reviewed_at"] - report["window_days"] * DAY
            )
            tags = {
                "asset": f["asset"],
                "environment": f["environment"],
                "role": f["role"],
                "layer": f["layer"],
                "artifact": f["digest"],
                "provider": f["provider"],
                "source": f["source"],
                "evidence": f["evidence"],
                "observedAt": str(f["observed_at"]),
                "scope": "current" if current else "historical",
                "decision": item["decision"],
            }
            if f["certificate"]:
                tags["certificateSha256"] = f["certificate"]
            assets.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "radar-" + digest(canonical(f)),
                    "name": f["algorithm"],
                    "cryptoProperties": {"assetType": "algorithm"},
                    "properties": [{"name": "radar:" + k, "value": v} for k, v in tags.items()],
                }
            )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": report["revision"],
        "components": sorted(assets, key=lambda a: a["bom-ref"]),
        "properties": [{"name": "radar:snapshot", "value": report["reference"]}],
    }


def executive(report: dict[str, Any]) -> bytes:
    from datetime import UTC, datetime
    from io import BytesIO

    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen.canvas import Canvas

    stream = BytesIO()
    page = Canvas(stream, pagesize=A4, invariant=1, pageCompression=1)
    w, h = A4
    page.setTitle("Cryptographic inventory | Decision brief")
    page.setAuthor("PQC Crypto Radar")

    def rect(x: float, y: float, width: float, height: float, tone: float) -> None:
        page.setFillGray(tone)
        page.rect(x, h - y - height, width, height, stroke=0, fill=1)

    def label(
        x: float,
        y: float,
        s: str,
        size: float = 10,
        tone: float = 0,
        bold: bool = False,
        mono: bool = False,
    ) -> None:
        page.setFillGray(tone)
        page.setFont("Courier" if mono else "Helvetica-Bold" if bold else "Helvetica", size)
        page.drawString(x, h - y, s)

    day = datetime.fromtimestamp(report["reviewed_at"], UTC).strftime("%d %b %Y").upper()
    rect(0, 0, w, 204, 0.055)
    for n in range(4):
        rect(38 + n * 5, 33 - (n % 3) * 4, 3, 7 + (n % 3) * 4, 1)
    label(68, 40, "PQC   /   CRYPTO RADAR", 10, 1, True)
    label(433, 40, day + "   UTC", 9, 0.86, mono=True)
    label(37, 99, "Migration decisions", 34, 1, True)
    label(
        39,
        127,
        "Evidence register    /    Owner review    /    Revision " + str(report["revision"]),
        12,
        0.86,
    )
    label(39, 176, "PRIVATE    /    AGGREGATE VIEW", 9, 0.78, mono=True)
    label(386, 176, "SNAPSHOT   " + report["reference"][:15], 9, 0.78, mono=True)
    figures = [
        ("DEPLOYMENTS", str(report["assets"])),
        ("ROLES EVIDENCED", str(report["evidenced"]) + " / " + str(report["required"])),
        ("ACTIONS OPEN", str(report["attention"])),
    ]
    for n, (cap, txt) in enumerate(figures):
        x = 39 + n * 176
        label(x, 239, cap, 9, 0.32, mono=True)
        label(x, 280, txt, 31, 0, True)
    rect(39, 304, w - 78, 1, 0.1)
    label(39, 339, "What needs a decision?", 18, 0, True)
    rows = [
        ("Hold", "Obtain current evidence or assign an owner."),
        ("Review", "Resolve stale, mixed or inconsistent records."),
        ("Plan", "Agree on transition timing and responsibilities."),
        ("Exception", "Track the approved window and its renewal date."),
        ("Recorded", "Keep the evidence for the next review."),
    ]
    for i, (state, action) in enumerate(rows):
        y = 368 + i * 43
        count = report["counts"].get(state.lower(), 0)
        rect(39, y - 12, 516, 37, 0.955 if i % 2 == 0 else 1)
        label(50, y + 11, state, 11, 0, True)
        label(139, y + 11, str(count), 12, 0.14, mono=True)
        label(200, y + 11, action, 10, 0.22)
    rect(39, 593, 516, 90, 0.075)
    label(54, 617, "NEGOTIATED HYBRID KEY EXCHANGE", 9, 0.75, mono=True)
    label(
        54,
        642,
        f"{report['hybrid_assets']} of {report['assets']} deployments had at least one recorded session.",
        13,
        1,
        True,
    )
    label(
        54,
        663,
        "A positive session says nothing about the remaining sessions or the certificate chain.",
        10,
        0.88,
    )
    label(39, 717, "Scope and interpretation", 12, 0, True)
    label(
        39,
        739,
        "Role coverage counts required roles with current evidence, including contested records.",
        10,
        0.26,
    )
    label(
        39,
        755,
        "The decision table also includes extra roles. See the private register for owners and sources.",
        10,
        0.26,
    )
    label(
        39,
        771,
        "These counts do not establish deployment coverage, compliance or migration readiness.",
        10,
        0.26,
    )
    rect(39, 794, 516, 0.6, 0.65)
    label(39, 813, "PQC CRYPTO RADAR    /    DECISION BRIEF", 8, 0.37, mono=True)
    label(514, 813, "01 / 01", 8, 0.37, mono=True)
    page.showPage()
    page.save()
    return stream.getvalue()


def html_view(report: dict[str, Any]) -> str:
    rows = [
        ("Required roles with evidence", f"{report['evidenced']} / {report['required']}"),
        ("Deployments with at least one hybrid session", str(report["hybrid_assets"])),
        ("Open decisions", str(report["attention"])),
        (
            "Scope",
            "Local inventory. Evidence on one connection does not establish fleet readiness.",
        ),
    ]
    for item in report["items"]:
        name = " / ".join([item["asset"], item["environment"], item["role"]])
        value = f"{item['decision'].upper()}   {item['risk']}/100   |   {item['owner']}   |   {item['next']}."
        if item["reasons"]:
            value += "   " + ", ".join(item["reasons"])
        rows.append((name, value))
    return render("Migration decisions", rows)


def products(report: dict[str, Any]) -> dict[str, bytes]:
    from .policy import RULES

    backlog = [
        {k: v for k, v in item.items() if k != "evidence"}
        for item in report["items"]
        if item["decision"] != "recorded"
    ]
    values = {
        "register.json": report,
        "cbom.json": cbom(report),
        "actions.json": backlog,
        "example.sarif": sarif("PQC Crypto Radar", report["items"], RULES),
    }
    return {
        **{k: (json.dumps(v, sort_keys=True, indent=2) + "\n").encode() for k, v in values.items()},
        "review.html": (html_view(report) + "\n").encode(),
        "executive.pdf": executive(report),
    }

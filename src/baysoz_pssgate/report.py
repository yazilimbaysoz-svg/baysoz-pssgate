"""Report renderers: text, JSON, SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .analyzer import Finding, ScanResult
from .rules import RULES

_SEVERITY_TO_SARIF = {
    "error": "error",
    "warning": "warning",
    "note": "note",
}


def render_text(result: ScanResult, suppressed: list[Finding] | None = None) -> str:
    suppressed = suppressed or []
    lines: list[str] = []
    lines.append("baysoz-pssgate scan report")
    lines.append(f"Source: {result.source}")
    lines.append(f"Profile: {result.profile}")
    lines.append(f"Objects scanned: {result.objects_scanned}")
    lines.append(f"Pod specs scanned: {result.pods_scanned}")
    lines.append(f"Findings: {len(result.findings)}")
    if suppressed:
        lines.append(f"Suppressed by policy: {len(suppressed)}")
    if result.errors:
        lines.append("Parse/load errors:")
        for err in result.errors:
            lines.append(f"  - {err}")
    if not result.findings:
        lines.append("")
        lines.append("No Pod Security Standards findings.")
        return "\n".join(lines) + "\n"

    counts = {"error": 0, "warning": 0, "note": 0}
    for f in result.findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines.append(
        "Severity counts: "
        f"error={counts.get('error', 0)} "
        f"warning={counts.get('warning', 0)} "
        f"note={counts.get('note', 0)}"
    )
    lines.append("")
    for f in result.findings:
        lines.append(f"[{f.severity.upper()}] {f.rule_id} {f.title}")
        lines.append(f"  resource: {f.resource}")
        lines.append(f"  location: {f.location}")
        lines.append(f"  message:  {f.message}")
    return "\n".join(lines) + "\n"


def render_json(result: ScanResult, suppressed: list[Finding] | None = None) -> str:
    suppressed = suppressed or []
    payload = {
        "tool": {
            "name": "baysoz-pssgate",
            "version": __version__,
            "vendor": "Baysöz Labs",
            "contact": "baysozlabs@proton.me",
        },
        "source": result.source,
        "profile": result.profile,
        "objects_scanned": result.objects_scanned,
        "pods_scanned": result.pods_scanned,
        "summary": _summary(result.findings),
        "suppressed_count": len(suppressed),
        "errors": result.errors,
        "findings": [f.to_dict() for f in result.findings],
        "suppressed": [f.to_dict() for f in suppressed],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _summary(findings: list[Finding]) -> dict[str, int]:
    out = {"error": 0, "warning": 0, "note": 0, "total": len(findings)}
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    return out


def render_sarif(result: ScanResult) -> str:
    rules_seen: list[str] = []
    seen = set()
    for f in result.findings:
        if f.rule_id not in seen:
            seen.add(f.rule_id)
            rules_seen.append(f.rule_id)
    # include all catalog rules for stable tool component? better include referenced; keeps small.
    sarif_rules: list[dict[str, Any]] = []
    for rid in rules_seen:
        rule = RULES.get(rid)
        if not rule:
            continue
        sarif_rules.append(
            {
                "id": rule.rule_id,
                "name": rule.rule_id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "defaultConfiguration": {"level": _SEVERITY_TO_SARIF.get(rule.severity, "warning")},
                "properties": {
                    "profile": rule.profile,
                    "severity": rule.severity,
                },
                "helpUri": "https://github.com/yazilimbaysoz-svg/baysoz-pssgate",
            }
        )

    results: list[dict[str, Any]] = []
    for f in result.findings:
        uri = f.source or result.source
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _SEVERITY_TO_SARIF.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": 1},
                        },
                        "logicalLocations": [
                            {
                                "name": f.location,
                                "kind": "object",
                                "fullyQualifiedName": f"{f.resource}:{f.location}",
                            }
                        ],
                    }
                ],
                "properties": {
                    "resource": f.resource,
                    "location": f.location,
                    "profile": f.profile,
                    "source": uri,
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-pssgate",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-pssgate",
                        "organization": "Baysöz Labs",
                        "rules": sarif_rules,
                        "properties": {
                            "contact": "baysozlabs@proton.me",
                        },
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "profile": result.profile,
                            "objectsScanned": result.objects_scanned,
                            "podsScanned": result.pods_scanned,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"

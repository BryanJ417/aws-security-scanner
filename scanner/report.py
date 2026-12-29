"""Finding dataclass and report rendering (text + JSON)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import List, Optional

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

_COLOR = {
    "CRITICAL": "\033[91m",
    "HIGH":     "\033[93m",
    "MEDIUM":   "\033[94m",
    "LOW":      "\033[92m",
}
_RESET = "\033[0m"


@dataclass
class Finding:
    title: str
    service: str
    severity: str          # CRITICAL | HIGH | MEDIUM | LOW
    description: str
    impact: str
    evidence: str          # exact snippet from input
    remediation: List[str]
    reference: str


def _sorted(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 99))


def _count(findings: List[Finding]) -> dict:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def _posture(counts: dict) -> str:
    critical_high = counts.get("CRITICAL", 0) + counts.get("HIGH", 0)
    if counts.get("CRITICAL", 0) > 0 or critical_high > 3:
        return "High Risk"
    if critical_high > 0:
        return "Needs Improvement"
    return "Secure"


def filter_severity(findings: List[Finding], severity_filter: Optional[List[str]]) -> List[Finding]:
    if not severity_filter:
        return findings
    allowed = {s.upper() for s in severity_filter}
    return [f for f in findings if f.severity in allowed]


# ── Text renderer ─────────────────────────────────────────────────────────────

def render_text(findings: List[Finding], severity_filter: Optional[List[str]] = None,
                color: bool = False) -> str:
    posture = _posture(_count(findings))  # judged before filtering: hiding a finding does not fix it
    findings = filter_severity(_sorted(findings), severity_filter)

    def paint(text: str, code: str) -> str:
        return f"{code}{text}{_RESET}" if color else text

    lines: List[str] = []
    lines.append("=" * 72)
    lines.append("  AWS SECURITY CONFIGURATION ANALYSIS REPORT")
    lines.append("=" * 72)

    if not findings:
        lines.append("\n  No findings matched the specified criteria.\n")
    else:
        for i, f in enumerate(findings, 1):
            severity = paint(f"{f.severity:8}", _COLOR.get(f.severity, ""))
            lines.append(f"\n[{i:02d}] {severity}  {f.title}")
            lines.append(f"      Service     : {f.service}")
            lines.append(f"      Description : {f.description}")
            lines.append(f"      Impact      : {f.impact}")
            evidence = f.evidence.replace("\n", "\n" + " " * 20)  # keep multi-line JSON aligned
            lines.append(f"      Evidence    : {evidence}")
            lines.append(f"      Reference   : {f.reference}")
            lines.append("      Remediation :")
            for step in f.remediation:
                lines.append(f"        - {step}")

    lines.append("\n" + "=" * 72)
    counts = _count(findings)
    posture_color = (
        _COLOR["CRITICAL"] if posture == "High Risk"
        else _COLOR["HIGH"] if posture == "Needs Improvement"
        else _COLOR["LOW"]
    )
    lines.append("  SUMMARY")
    lines.append(f"    Total findings  : {len(findings)}")
    lines.append(f"    Critical        : {counts['CRITICAL']}")
    lines.append(f"    High            : {counts['HIGH']}")
    lines.append(f"    Medium          : {counts['MEDIUM']}")
    lines.append(f"    Low             : {counts['LOW']}")
    lines.append(f"    Critical + High : {counts['CRITICAL'] + counts['HIGH']}")
    lines.append(f"    Risk Posture    : {paint(posture, posture_color)}")
    lines.append("=" * 72)

    return "\n".join(lines)


# ── JSON renderer ─────────────────────────────────────────────────────────────

def render_json(findings: List[Finding], severity_filter: Optional[List[str]] = None) -> str:
    posture = _posture(_count(findings))
    findings = filter_severity(_sorted(findings), severity_filter)
    counts = _count(findings)

    output = {
        "summary": {
            "total_findings": len(findings),
            "critical": counts["CRITICAL"],
            "high": counts["HIGH"],
            "medium": counts["MEDIUM"],
            "low": counts["LOW"],
            "critical_high_count": counts["CRITICAL"] + counts["HIGH"],
            "risk_posture": posture,
        },
        "findings": [
            {
                "title": f.title,
                "service": f.service,
                "severity": f.severity,
                "description": f.description,
                "impact": f.impact,
                "evidence": f.evidence,
                "remediation": f.remediation,
                "reference": f.reference,
            }
            for f in findings
        ],
    }
    return json.dumps(output, indent=2)

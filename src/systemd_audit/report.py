"""Human-readable and JSON reports for systemd-audit."""

from __future__ import annotations

from typing import Any

from .core import AuditResult, Finding


def _severity_counts(findings: tuple[Finding, ...]) -> dict[str, int]:
    return {
        "high": sum(1 for finding in findings if finding.severity == "high"),
        "medium": sum(1 for finding in findings if finding.severity == "medium"),
        "low": sum(1 for finding in findings if finding.severity == "low"),
    }


def render_text(result: AuditResult) -> str:
    lines = [
        f"target: {result.target}",
        f"units: {len(result.units)}",
        f"findings: {len(result.findings)}",
    ]
    for finding in result.findings:
        lines.append(f"  [{finding.severity}] {finding.unit}: {finding.message}")
    return "\n".join(lines)


def report_to_dict(result: AuditResult) -> dict[str, Any]:
    return {
        "target": result.target,
        "units": [
            {
                "path": audit.path,
                "name": audit.name,
                "dropins": list(audit.dropins),
                "findings": [
                    {
                        "severity": finding.severity,
                        "code": finding.code,
                        "message": finding.message,
                    }
                    for finding in audit.findings
                ],
            }
            for audit in result.units
        ],
        "summary": {
            "units": len(result.units),
            "findings": len(result.findings),
            **_severity_counts(result.findings),
        },
        "findings": [
            {
                "unit": finding.unit,
                "severity": finding.severity,
                "code": finding.code,
                "message": finding.message,
            }
            for finding in result.findings
        ],
    }

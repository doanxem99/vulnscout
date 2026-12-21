"""SARIF 2.1.0 export for GitHub code scanning."""

from __future__ import annotations

from urllib.parse import quote

from vulnscout.models import Finding
from vulnscout.pipeline import ScanResult

_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "moderate": "warning",
    "low": "note",
    "unknown": "note",
}


def _rule(finding: Finding) -> dict:
    advisory = finding.advisory
    return {
        "id": advisory.id,
        "name": advisory.id,
        "shortDescription": {"text": advisory.summary},
        "helpUri": f"https://osv.dev/vulnerability/{advisory.id}",
        "properties": {
            "severity": advisory.severity,
            "cvss_score": advisory.cvss_score,
            "epss_score": advisory.epss_score,
            "epss_percentile": advisory.epss_percentile,
            "fixed_version": advisory.fixed_version,
        },
    }


def sarif_json(
    result: ScanResult,
    tool_version: str,
    source_path: str | None = None,
) -> dict:
    location = quote(source_path or "installed environment", safe=":/")
    rules: list[dict] = []
    rule_indexes: dict[str, int] = {}
    results: list[dict] = []
    for finding in result.findings:
        advisory = finding.advisory
        if advisory.id not in rule_indexes:
            rule_indexes[advisory.id] = len(rules)
            rules.append(_rule(finding))
        results.append(
            {
                "ruleId": advisory.id,
                "ruleIndex": rule_indexes[advisory.id],
                "level": _LEVELS.get(advisory.severity, "note"),
                "message": {
                    "text": f"{finding.package.name} {finding.package.version}: {advisory.summary}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": location},
                        }
                    }
                ],
                "properties": {
                    "package": finding.package.name,
                    "version": finding.package.version,
                    "ecosystem": finding.package.ecosystem,
                    "severity": advisory.severity,
                    "in_kev": finding.in_kev,
                    "fixed_version": advisory.fixed_version,
                    "resolved_from": finding.package.resolved_from,
                    "epss_score": advisory.epss_score,
                    "epss_percentile": advisory.epss_percentile,
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VulnScout",
                        "version": tool_version,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }

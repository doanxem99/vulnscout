"""Deterministic ranking: exploitation first, then severity, then fix availability."""

from __future__ import annotations

from vulnscout.models import Finding

_QUALITATIVE = {"critical": 9.5, "high": 8.0, "moderate": 5.5, "medium": 5.5, "low": 2.0}


def _severity_weight(finding: Finding) -> float:
    score = finding.advisory.cvss_score
    if score is not None:
        return score
    return _QUALITATIVE.get(finding.advisory.severity, -1.0)


def _epss_weight(finding: Finding) -> float:
    score = finding.advisory.epss_score
    return score if score is not None else -1.0


def _reasons(finding: Finding) -> tuple[str, ...]:
    advisory = finding.advisory
    reasons: list[str] = []
    if finding.in_kev:
        reasons.append("In CISA KEV catalog: known to be exploited in the wild")
    if advisory.cvss_score is not None:
        reasons.append(f"CVSS {advisory.cvss_score:.1f} ({advisory.severity})")
    elif advisory.severity != "unknown":
        reasons.append(f"Severity {advisory.severity} (no CVSS v3 score published)")
    else:
        reasons.append("No severity published by the source")
    if advisory.epss_score is not None:
        percentile = advisory.epss_percentile or 0.0
        reasons.append(f"EPSS {advisory.epss_score:.1%} (percentile {percentile:.0%})")
    else:
        reasons.append("EPSS unavailable")
    if advisory.fixed_version:
        reasons.append(f"Fix available: {advisory.fixed_version}")
    else:
        reasons.append("No fixed version published")
    return tuple(reasons)


def rank_findings(findings: list[Finding]) -> list[Finding]:
    ordered = sorted(
        findings,
        key=lambda f: (
            -int(f.in_kev),
            -_severity_weight(f),
            -_epss_weight(f),
            -int(bool(f.advisory.fixed_version)),
            f.package.name,
            f.advisory.id,
        ),
    )
    for position, finding in enumerate(ordered, start=1):
        finding.rank = position
        finding.reasons = _reasons(finding)
    return ordered

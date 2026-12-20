"""The shared scan pipeline used by both the CLI and the HTTP API."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from vulnscout.cache import ResponseCache
from vulnscout.llm.client import LLMClient
from vulnscout.llm.explain import explain_finding
from vulnscout.llm.qa import answer_question
from vulnscout.matching import match_packages
from vulnscout.models import Advisory, Answer, Explanation, Finding, Package
from vulnscout.osv_store import OSVStore
from vulnscout.parsing import parse_requirements_text
from vulnscout.ranking import rank_findings

LIMITS_NOTICE = (
    "Covers Python (PyPI), npm and yarn/pnpm lockfiles, Go (go.sum), Rust (Cargo.lock), "
    "Ruby (Gemfile.lock) and PHP (composer.lock). 'No match' means no published "
    "vulnerability as of the last data update; it does not mean the software is safe. "
    "VulnScout supports a security review and does not replace one."
)

GATE_LEVELS = ("kev", "critical", "high", "medium", "any")

_SEVERITY_RANK = {
    "unknown": 0,
    "low": 1,
    "moderate": 2,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_GATE_THRESHOLD = {"medium": 2, "high": 3, "critical": 4}


def gate_failures(findings: list[Finding], level: str) -> list[Finding]:
    """Findings that should fail a CI gate at this level, highest severity first."""
    if level not in GATE_LEVELS:
        raise ValueError(f"unknown gate level '{level}'; use one of {list(GATE_LEVELS)}")
    if level == "any":
        selected = list(findings)
    elif level == "kev":
        selected = [finding for finding in findings if finding.in_kev]
    else:
        threshold = _GATE_THRESHOLD[level]
        selected = [
            finding
            for finding in findings
            if finding.advisory.severity == "unknown"
            or _SEVERITY_RANK.get(finding.advisory.severity, 0) >= threshold
        ]
    return sorted(selected, key=lambda finding: finding.rank or 0)


@dataclass
class ScanResult:
    packages: list[Package]
    findings: list[Finding]
    explanations: list[Explanation]
    no_match: list[str]
    not_checked: list[str] = field(default_factory=list)


def scan_text(
    requirements_text: str,
    store: OSVStore,
    client: LLMClient | None = None,
    cache: ResponseCache | None = None,
    compression_level: int = 0,
    explain: bool = True,
    base_dir: Path | None = None,
    allow_includes: bool = True,
    explain_limit: int | None = None,
) -> ScanResult:
    return scan_packages(
        parse_requirements_text(requirements_text, base_dir, allow_includes),
        store,
        client=client,
        cache=cache,
        compression_level=compression_level,
        explain=explain,
        explain_limit=explain_limit,
    )


def scan_packages(
    packages: list[Package],
    store: OSVStore,
    client: LLMClient | None = None,
    cache: ResponseCache | None = None,
    compression_level: int = 0,
    explain: bool = True,
    explain_limit: int | None = None,
) -> ScanResult:
    findings = rank_findings(match_packages(packages, store))
    explanations: list[Explanation] = []
    if explain and client is not None:
        targets = findings if explain_limit is None else findings[:explain_limit]
        explanations = [
            explain_finding(
                finding, client, cache=cache, compression_level=compression_level
            )
            for finding in targets
        ]
    if cache is not None:
        cache.flush()
    unsynced = store.unsynced_packages(packages)
    unsynced_ids = {id(package) for package in unsynced}
    not_checked = list(
        dict.fromkeys(f"{package.name} {package.version} (not synced)" for package in unsynced)
    )
    packages_with_findings = {
        (finding.package.ecosystem, finding.package.name) for finding in findings
    }
    no_match = sorted(
        {
            package.name
            for package in packages
            if id(package) not in unsynced_ids
            and (package.ecosystem, package.name) not in packages_with_findings
        }
    )
    return ScanResult(packages, findings, explanations, no_match, not_checked)


def ask_text(
    question: str,
    requirements_text: str,
    store: OSVStore,
    client: LLMClient,
    cache: ResponseCache | None = None,
    base_dir: Path | None = None,
    allow_includes: bool = True,
) -> Answer:
    return ask_packages(
        question,
        parse_requirements_text(requirements_text, base_dir, allow_includes),
        store,
        client,
        cache=cache,
    )


def ask_packages(
    question: str,
    packages: list[Package],
    store: OSVStore,
    client: LLMClient,
    cache: ResponseCache | None = None,
) -> Answer:
    findings = rank_findings(match_packages(packages, store))
    answer = answer_question(question, findings, client, cache=cache)
    if cache is not None:
        cache.flush()
    return answer


def advisory_dict(advisory: Advisory) -> dict:
    return {
        "id": advisory.id,
        "aliases": list(advisory.aliases),
        "summary": advisory.summary,
        "severity": advisory.severity,
        "cvss_score": advisory.cvss_score,
        "fixed_version": advisory.fixed_version,
        "references": list(advisory.references),
    }


def explanation_dict(explanation: Explanation) -> dict:
    return {
        "finding_id": explanation.finding_id,
        "plain_explanation": explanation.plain_explanation,
        "recommended_action": explanation.recommended_action,
        "fixed_version": explanation.fixed_version,
        "citations": list(explanation.citations),
        "refused": explanation.refused,
        "cached": explanation.cached,
    }


def finding_dict(finding: Finding, explanation: Explanation | None = None) -> dict:
    payload = {
        "rank": finding.rank,
        "package": finding.package.name,
        "version": finding.package.version,
        "ecosystem": finding.package.ecosystem,
        "resolved_from": finding.package.resolved_from,
        "in_kev": finding.in_kev,
        "reasons": list(finding.reasons),
        "advisory": advisory_dict(finding.advisory),
    }
    if explanation is not None:
        payload["explanation"] = explanation_dict(explanation)
    return payload

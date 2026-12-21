"""Core data structures shared by the deterministic core and the LLM layer."""

from __future__ import annotations

from dataclasses import dataclass

from packaging.utils import canonicalize_name


def normalize_name(name: str, ecosystem: str = "PyPI") -> str:
    """Per-ecosystem package naming: PyPI canonical, npm lowercase, Go/Ruby case-sensitive."""
    if ecosystem in ("Go", "RubyGems"):
        return name.strip()
    if ecosystem in ("npm", "crates.io", "Packagist"):
        return name.strip().lower()
    return canonicalize_name(name)


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    raw_line: str
    extras: tuple[str, ...] = ()
    markers: str | None = None
    resolved_from: str | None = None
    ecosystem: str = "PyPI"


@dataclass(frozen=True)
class AffectedRange:
    """OSV ecosystem range. `fixed` is exclusive, `last_affected` is inclusive."""

    introduced: str | None = None
    fixed: str | None = None
    last_affected: str | None = None


@dataclass(frozen=True)
class Advisory:
    id: str
    package_name: str
    summary: str
    details: str = ""
    aliases: tuple[str, ...] = ()
    cvss_score: float | None = None
    affected_ranges: tuple[AffectedRange, ...] = ()
    fixed_version: str | None = None
    references: tuple[str, ...] = ()
    severity_label: str = ""
    package_ecosystem: str = "PyPI"
    affected_versions: tuple[str, ...] = ()
    epss_score: float | None = None
    epss_percentile: float | None = None

    @property
    def severity(self) -> str:
        score = self.cvss_score
        if score is not None:
            if score >= 9.0:
                return "critical"
            if score >= 7.0:
                return "high"
            if score >= 4.0:
                return "medium"
            return "low"
        label = self.severity_label
        return label if label in ("critical", "high", "moderate", "medium", "low") else "unknown"


@dataclass
class Finding:
    package: Package
    advisory: Advisory
    in_kev: bool = False
    rank: int = 0
    reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class Explanation:
    finding_id: str
    plain_explanation: str
    recommended_action: str
    fixed_version: str | None
    citations: tuple[str, ...]
    refused: bool = False
    cached: bool = False


@dataclass(frozen=True)
class Answer:
    question: str
    answer: str
    citations: tuple[str, ...]
    matched_finding_ids: tuple[str, ...] = ()
    refused: bool = False
    cached: bool = False

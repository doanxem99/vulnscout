"""Offline version-range matching against stored OSV advisories. No AI here."""

from __future__ import annotations

from dataclasses import replace

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from vulnscout.models import Advisory, AffectedRange, Finding, Package
from vulnscout.osv_store import OSVStore


def fixed_version_for(
    version: str, ranges: tuple[AffectedRange, ...], fallback: str | None = None
) -> str | None:
    """The nearest fix on the branch that actually affects this installed version."""
    candidates = []
    for item in ranges:
        if item.fixed and is_version_affected(version, (item,)):
            candidates.append(item.fixed)
    if not candidates:
        return fallback
    try:
        return str(min(candidates, key=Version))
    except InvalidVersion:
        return sorted(candidates)[0]


def is_version_affected(version_str: str, ranges: tuple[AffectedRange, ...]) -> bool:
    try:
        version = Version(version_str)
    except InvalidVersion:
        return False
    for item in ranges:
        introduced = item.introduced
        if introduced in (None, "", "0"):
            lower_ok = True
        else:
            try:
                lower_ok = version >= Version(introduced)
            except InvalidVersion:
                lower_ok = False
        if not lower_ok:
            continue
        if item.fixed:
            try:
                upper_ok = version < Version(item.fixed)
            except InvalidVersion:
                upper_ok = False
        elif item.last_affected:
            try:
                upper_ok = version <= Version(item.last_affected)
            except InvalidVersion:
                upper_ok = False
        else:
            upper_ok = True
        if upper_ok:
            return True
    return False


def _dedupe_key(advisory: Advisory) -> tuple[str, str]:
    cves = sorted(a for a in advisory.aliases if a.startswith("CVE-"))
    return (canonicalize_name(advisory.package_name), cves[0] if cves else advisory.id)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """OSV carries the same CVE as GHSA and PYSEC records; keep the richest one."""
    best: dict[tuple[str, str], Finding] = {}
    for finding in findings:
        key = _dedupe_key(finding.advisory)
        current = best.get(key)
        if current is None:
            best[key] = finding
            continue
        if current.advisory.id.startswith("GHSA-") and not finding.advisory.id.startswith("GHSA-"):
            continue
        if finding.advisory.id.startswith("GHSA-") or len(finding.advisory.details) > len(
            current.advisory.details
        ):
            best[key] = finding
    return list(best.values())


def match_packages(packages: list[Package], store: OSVStore) -> list[Finding]:
    findings: list[Finding] = []
    for package in packages:
        for advisory in store.get_advisories_for_package(package.name):
            if not advisory.affected_ranges:
                continue
            if is_version_affected(package.version, advisory.affected_ranges):
                nearest_fix = fixed_version_for(
                    package.version, advisory.affected_ranges, advisory.fixed_version
                )
                finding_advisory = (
                    replace(advisory, fixed_version=nearest_fix)
                    if nearest_fix != advisory.fixed_version
                    else advisory
                )
                findings.append(
                    Finding(
                        package=package,
                        advisory=finding_advisory,
                        in_kev=store.is_in_kev(finding_advisory),
                    )
                )
    return _dedupe(findings)

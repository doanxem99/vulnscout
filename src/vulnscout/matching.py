"""Offline version-range matching against stored OSV advisories. No AI here."""

from __future__ import annotations

import re
from dataclasses import replace
from functools import cmp_to_key

from packaging.version import InvalidVersion, Version

from vulnscout.models import Advisory, AffectedRange, Finding, Package, normalize_name
from vulnscout.osv_store import OSVStore

_SEMVER_RE = re.compile(
    r"^(?P<major>0|[1-9]\d*)\.(?P<minor>0|[1-9]\d*)\.(?P<patch>0|[1-9]\d*)"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+(?P<build>[0-9A-Za-z.-]+))?$"
)


def parse_semver(version_str: str, allow_v_prefix: bool = False) -> tuple | None:
    """Parse an npm/Go SemVer string; None when it is not SemVer 2.0.0."""
    text = (version_str or "").strip()
    if allow_v_prefix and text.startswith("v"):
        text = text[1:]
    match = _SEMVER_RE.match(text)
    if not match:
        return None
    pre = tuple(match["pre"].split(".")) if match["pre"] else ()
    build = tuple(match["build"].split(".")) if match["build"] else ()
    for token in pre:
        if not token:
            return None
        if token.isdigit() and len(token) > 1 and token.startswith("0"):
            return None
    for token in build:
        if not token:
            return None
    return (int(match["major"]), int(match["minor"]), int(match["patch"]), pre)


def _compare_semver(left: tuple, right: tuple) -> int:
    for index in range(3):
        if left[index] != right[index]:
            return -1 if left[index] < right[index] else 1
    left_pre, right_pre = left[3], right[3]
    if not left_pre and not right_pre:
        return 0
    if not left_pre:
        return 1
    if not right_pre:
        return -1
    for a, b in zip(left_pre, right_pre):
        a_numeric, b_numeric = a.isdigit(), b.isdigit()
        if a_numeric and b_numeric:
            if int(a) != int(b):
                return -1 if int(a) < int(b) else 1
        elif a_numeric != b_numeric:
            return -1 if a_numeric else 1
        elif a != b:
            return -1 if a < b else 1
    if len(left_pre) != len(right_pre):
        return -1 if len(left_pre) < len(right_pre) else 1
    return 0


_RUBY_VERSION_RE = re.compile(
    r"^[0-9]+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def _ruby_tokens(version: str) -> list[int | str] | None:
    text = (version or "").strip()
    if not _RUBY_VERSION_RE.match(text):
        return None
    text = text.replace("-", ".pre.")
    tokens: list[int | str] = []
    for part in text.split("."):
        if not part:
            return None
        for match in re.finditer(r"\d+|[A-Za-z]+", part):
            token = match.group()
            tokens.append(int(token) if token.isdigit() else token.lower())
    if not tokens or not isinstance(tokens[0], int):
        return None
    return tokens


def _compare_token_lists(a: list, b: list) -> int:
    for index in range(max(len(a), len(b))):
        x = a[index] if index < len(a) else None
        y = b[index] if index < len(b) else None
        if x is None:
            if isinstance(y, str):
                return 1
            if y == 0:
                continue
            return -1
        if y is None:
            if isinstance(x, str):
                return -1
            if x == 0:
                continue
            return 1
        if isinstance(x, int) and isinstance(y, int):
            if x != y:
                return -1 if x < y else 1
        elif isinstance(x, str) and isinstance(y, str):
            if x != y:
                return -1 if x < y else 1
        else:
            return -1 if isinstance(x, str) else 1
    return 0


def _compare_rubygems(left: str, right: str) -> int | None:
    a = _ruby_tokens(left)
    b = _ruby_tokens(right)
    if a is None or b is None:
        return None
    return _compare_token_lists(a, b)


def _packagist_tokens(version: str) -> list[int | str] | None:
    text = (version or "").strip()
    if text.startswith("v"):
        text = text[1:]
    return _ruby_tokens(text)


def valid_packagist_version(version: str) -> bool:
    return _packagist_tokens(version) is not None


def _compare(left: str, right: str, ecosystem: str) -> int | None:
    if ecosystem == "PyPI":
        try:
            a, b = Version(left), Version(right)
        except InvalidVersion:
            return None
        return (a > b) - (a < b)
    if ecosystem in ("RubyGems", "Packagist"):
        a = _ruby_tokens(left) if ecosystem == "RubyGems" else _packagist_tokens(left)
        b = _ruby_tokens(right) if ecosystem == "RubyGems" else _packagist_tokens(right)
        if a is None or b is None:
            return None
        return _compare_token_lists(a, b)
    prefix = ecosystem == "Go"
    a = parse_semver(left, allow_v_prefix=prefix)
    b = parse_semver(right, allow_v_prefix=prefix)
    if a is None or b is None:
        return None
    return _compare_semver(a, b)


def _valid_version(version: str, ecosystem: str) -> bool:
    if ecosystem == "PyPI":
        try:
            Version(version)
        except InvalidVersion:
            return False
        return True
    if ecosystem == "RubyGems":
        return _ruby_tokens(version) is not None
    if ecosystem == "Packagist":
        return _packagist_tokens(version) is not None
    return parse_semver(version, allow_v_prefix=ecosystem == "Go") is not None


def fixed_version_for(
    version: str,
    ranges: tuple[AffectedRange, ...],
    fallback: str | None = None,
    ecosystem: str = "PyPI",
) -> str | None:
    """The nearest fix on the branch that actually affects this installed version."""
    candidates = []
    for item in ranges:
        if item.fixed and is_version_affected(version, (item,), ecosystem):
            candidates.append(item.fixed)
    if not candidates:
        return fallback
    ordered = sorted(candidates, key=cmp_to_key(lambda a, b: _compare(a, b, ecosystem) or 0))
    return ordered[0]


def is_version_affected(
    version_str: str, ranges: tuple[AffectedRange, ...], ecosystem: str = "PyPI"
) -> bool:
    if not _valid_version(version_str, ecosystem):
        return False
    for item in ranges:
        introduced = item.introduced
        if introduced in (None, "", "0"):
            lower_ok = True
        else:
            comparison = _compare(version_str, introduced, ecosystem)
            lower_ok = comparison is not None and comparison >= 0
        if not lower_ok:
            continue
        if item.fixed:
            comparison = _compare(version_str, item.fixed, ecosystem)
            upper_ok = comparison is not None and comparison < 0
        elif item.last_affected:
            comparison = _compare(version_str, item.last_affected, ecosystem)
            upper_ok = comparison is not None and comparison <= 0
        else:
            upper_ok = True
        if upper_ok:
            return True
    return False


def _dedupe_key(advisory: Advisory, version: str) -> tuple[str, str, str, str]:
    cves = sorted(a for a in advisory.aliases if a.startswith("CVE-"))
    return (
        advisory.package_ecosystem,
        normalize_name(advisory.package_name, advisory.package_ecosystem),
        version,
        cves[0] if cves else advisory.id,
    )


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """OSV carries the same CVE as GHSA and PYSEC records; keep the richest one."""
    best: dict[tuple[str, str, str, str], Finding] = {}
    for finding in findings:
        key = _dedupe_key(finding.advisory, finding.package.version)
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
    advisories_by_package = store.get_advisories_for_packages(packages)
    kev = store.kev_ids()
    for package in packages:
        key = (package.ecosystem, normalize_name(package.name, package.ecosystem))
        for advisory in advisories_by_package.get(key, ()):
            if advisory.affected_ranges:
                affected = is_version_affected(
                    package.version, advisory.affected_ranges, package.ecosystem
                )
            else:
                affected = package.version in advisory.affected_versions
            if affected:
                nearest_fix = fixed_version_for(
                    package.version,
                    advisory.affected_ranges,
                    advisory.fixed_version,
                    package.ecosystem,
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
                        in_kev=bool({advisory.id, *advisory.aliases} & kev),
                    )
                )
    return _dedupe(findings)

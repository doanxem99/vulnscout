"""SBOM export: CycloneDX 1.5 JSON and SPDX 2.3 tag-value."""

from __future__ import annotations

import hashlib
import re
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

from vulnscout.models import Package
from vulnscout.pipeline import ScanResult

_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
    "unknown": "unknown",
}


_PURL_TYPE = {
    "PyPI": "pypi",
    "npm": "npm",
    "Go": "golang",
    "crates.io": "cargo",
    "RubyGems": "gem",
    "Packagist": "composer",
}


def _purl(package: Package) -> str:
    purl_type = _PURL_TYPE.get(package.ecosystem, package.ecosystem.lower())
    safe_name = "/.-_" if package.ecosystem in ("npm", "Go", "Packagist") else ".-_"
    name_value = package.name.lower() if package.ecosystem == "Go" else package.name
    name = quote(name_value, safe=safe_name)
    version = quote(package.version, safe=".-_")
    return f"pkg:{purl_type}/{name}@{version}"


def _unique_packages(result: ScanResult) -> list[Package]:
    seen: set[tuple[str, str, str]] = set()
    packages = []
    for package in result.packages:
        key = (package.ecosystem, package.name, package.version)
        if key in seen:
            continue
        seen.add(key)
        packages.append(package)
    return sorted(packages, key=lambda package: (package.name, package.version, package.ecosystem))


def cyclonedx_json(result: ScanResult, tool_version: str) -> dict:
    components = []
    for package in _unique_packages(result):
        component = {
            "type": "library",
            "bom-ref": _purl(package),
            "name": package.name,
            "version": package.version,
            "purl": _purl(package),
        }
        if package.resolved_from:
            component["properties"] = [
                {"name": "vulnscout:resolved_from", "value": package.resolved_from}
            ]
        components.append(component)
    vulnerabilities = []
    for finding in result.findings:
        advisory = finding.advisory
        rating = {
            "source": {"name": "OSV"},
            "severity": _SEVERITY.get(advisory.severity, "unknown"),
        }
        if advisory.cvss_score is not None:
            rating["score"] = advisory.cvss_score
        entry = {
            "id": advisory.id,
            "source": {
                "name": "OSV",
                "url": f"https://osv.dev/vulnerability/{advisory.id}",
            },
            "description": advisory.summary,
            "ratings": [rating],
            "affects": [{"ref": _purl(finding.package)}],
        }
        if advisory.fixed_version:
            entry["recommendation"] = f"Upgrade to {advisory.fixed_version} or later."
        properties = []
        if finding.in_kev:
            properties.append({"name": "vulnscout:known_exploited", "value": "true"})
        if finding.package.resolved_from:
            properties.append(
                {"name": "vulnscout:resolved_from", "value": finding.package.resolved_from}
            )
        if properties:
            entry["properties"] = properties
        vulnerabilities.append(entry)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": "vulnscout", "version": tool_version}
                ]
            }
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    }


def _spdx_id(package: Package) -> str:
    slug = re.sub(r"[^A-Za-z0-9.-]", "-", f"{package.ecosystem}-{package.name}-{package.version}")
    digest = hashlib.sha1(
        f"{package.ecosystem}:{package.name}@{package.version}".encode("utf-8")
    ).hexdigest()[:8]
    return f"SPDXRef-Package-{slug}-{digest}"


def _namespace(packages: list[Package]) -> str:
    material = "\n".join(
        f"{package.ecosystem}:{package.name}@{package.version}" for package in packages
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]
    return f"https://vulnscout.local/spdx/{digest}-{uuid.uuid4().hex[:12]}"


def spdx_text(result: ScanResult, tool_version: str) -> str:
    packages = _unique_packages(result)
    findings_by_component: dict[tuple[str, str, str], list] = {}
    for finding in result.findings:
        findings_by_component.setdefault(
            (
                finding.package.ecosystem,
                finding.package.name,
                finding.package.version,
            ),
            [],
        ).append(finding)

    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        "SPDXVersion: SPDX-2.3",
        "DataLicense: CC0-1.0",
        "SPDXID: SPDXRef-DOCUMENT",
        "DocumentName: vulnscout-sbom",
        f"DocumentNamespace: {_namespace(packages)}",
        f"Creator: Tool: vulnscout-{tool_version}",
        f"Created: {created}",
    ]
    for package in packages:
        identifier = _spdx_id(package)
        lines += [
            "",
            f"PackageName: {package.name}",
            f"SPDXID: {identifier}",
            f"PackageVersion: {package.version}",
            "PackageDownloadLocation: NOASSERTION",
            "FilesAnalyzed: false",
            "PackageLicenseConcluded: NOASSERTION",
            "PackageLicenseDeclared: NOASSERTION",
            "PackageCopyrightText: NOASSERTION",
            f"ExternalRef: PACKAGE-MANAGER purl {_purl(package)}",
        ]
        findings = findings_by_component.get((package.ecosystem, package.name, package.version), [])
        comment_parts = []
        if findings:
            described = ", ".join(
                f"{finding.advisory.id} "
                f"({finding.advisory.severity}{', KEV' if finding.in_kev else ''})"
                for finding in findings
            )
            comment_parts.append(f"Known vulnerabilities: {described}")
        if package.resolved_from:
            comment_parts.append(f"Version source: {package.resolved_from}")
        if comment_parts:
            lines.append(f"PackageComment: {'; '.join(comment_parts)}")
        lines.append(f"Relationship: SPDXRef-DOCUMENT DESCRIBES {identifier}")
    return "\n".join(lines) + "\n"

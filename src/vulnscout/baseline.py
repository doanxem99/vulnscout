"""Baseline JSON reports for only-new-findings gating."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from vulnscout.models import Finding

BaselineKey = tuple[str, str, str, str]


class BaselineError(ValueError):
    """Raised when a baseline report cannot be read or validated."""


def finding_key(finding: Finding) -> BaselineKey:
    return (
        finding.package.ecosystem,
        finding.package.name,
        finding.package.version,
        finding.advisory.id,
    )


def _required_string(entry: dict[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise BaselineError(f"{where}: '{key}' must be a non-empty string")
    return value


def parse_baseline_text(content: str, source: str = "baseline.json") -> set[BaselineKey]:
    try:
        document = json.loads(content)
    except json.JSONDecodeError as exc:
        raise BaselineError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("findings"), list):
        raise BaselineError(f'{source}: expected an object with a "findings" list')
    keys: set[BaselineKey] = set()
    for index, raw in enumerate(document["findings"], start=1):
        where = f"{source}: findings[{index}]"
        if not isinstance(raw, dict):
            raise BaselineError(f"{where}: entry must be an object")
        advisory = raw.get("advisory")
        if not isinstance(advisory, dict):
            raise BaselineError(f"{where}: 'advisory' must be an object")
        keys.add(
            (
                _required_string(raw, "ecosystem", where),
                _required_string(raw, "package", where),
                _required_string(raw, "version", where),
                _required_string(advisory, "id", where),
            )
        )
    return keys


def load_baseline_file(path: Path) -> set[BaselineKey]:
    path = Path(path)
    if not path.is_file():
        raise BaselineError(f"baseline file not found: {path}")
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise BaselineError(f"{path}: cannot read baseline file: {exc}") from exc
    return parse_baseline_text(content, str(path))


def partition_findings(
    findings: list[Finding],
    baseline: set[BaselineKey],
) -> tuple[list[Finding], list[Finding]]:
    new: list[Finding] = []
    existing: list[Finding] = []
    for finding in findings:
        if finding_key(finding) in baseline:
            existing.append(finding)
        else:
            new.append(finding)
    return new, existing

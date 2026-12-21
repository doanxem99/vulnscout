"""Project ignore rules for documented risk acceptance."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from vulnscout.models import Finding


class IgnoreError(ValueError):
    """Raised when an ignore file cannot be read or validated."""


@dataclass(frozen=True)
class IgnoreRule:
    advisory_id: str
    reason: str
    package: str | None = None
    expires: date | None = None


@dataclass(frozen=True)
class IgnoredFinding:
    finding: Finding
    rule: IgnoreRule


_ALLOWED_FIELDS = {"advisory", "package", "reason", "expires"}


def _required_string(entry: dict[str, Any], key: str, where: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str) or not value.strip():
        raise IgnoreError(f"{where}: '{key}' must be a non-empty string")
    return value.strip()


def parse_ignore_text(content: str, source: str = ".vulnscout-ignore") -> list[IgnoreRule]:
    if not content.strip():
        return []
    try:
        document = json.loads(content)
    except json.JSONDecodeError as exc:
        raise IgnoreError(f"{source}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("ignores"), list):
        raise IgnoreError(f'{source}: expected an object with an "ignores" list')

    rules: list[IgnoreRule] = []
    for index, raw in enumerate(document["ignores"], start=1):
        where = f"{source}: ignores[{index}]"
        if not isinstance(raw, dict):
            raise IgnoreError(f"{where}: entry must be an object")
        unknown = set(raw) - _ALLOWED_FIELDS
        if unknown:
            raise IgnoreError(f"{where}: unknown field(s): {', '.join(sorted(unknown))}")
        advisory_id = _required_string(raw, "advisory", where)
        reason = _required_string(raw, "reason", where)
        package = raw.get("package")
        if package is not None:
            if not isinstance(package, str) or not package.strip():
                raise IgnoreError(f"{where}: 'package' must be a non-empty string")
            package = package.strip()
        expires_raw = raw.get("expires")
        expires: date | None = None
        if expires_raw is not None:
            if not isinstance(expires_raw, str) or len(expires_raw) != 10:
                raise IgnoreError(f"{where}: 'expires' must be a YYYY-MM-DD date")
            try:
                expires = date.fromisoformat(expires_raw)
            except ValueError as exc:
                raise IgnoreError(
                    f"{where}: invalid expiry date '{expires_raw}'; use YYYY-MM-DD"
                ) from exc
        rules.append(IgnoreRule(advisory_id, reason, package, expires))
    return rules


def load_ignore_file(path: Path) -> list[IgnoreRule]:
    path = Path(path)
    if not path.is_file():
        raise IgnoreError(f"ignore file not found: {path}")
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise IgnoreError(f"{path}: cannot read ignore file: {exc}") from exc
    return parse_ignore_text(content, str(path))


def apply_ignores(
    findings: list[Finding],
    rules: list[IgnoreRule],
    *,
    today: date | None = None,
) -> tuple[list[Finding], list[IgnoredFinding]]:
    current = today or date.today()
    active_rules = [rule for rule in rules if rule.expires is None or rule.expires >= current]
    active: list[Finding] = []
    ignored: list[IgnoredFinding] = []
    for finding in findings:
        rule = next(
            (
                candidate
                for candidate in active_rules
                if candidate.advisory_id == finding.advisory.id
                and (candidate.package is None or candidate.package == finding.package.name)
            ),
            None,
        )
        if rule is None:
            active.append(finding)
        else:
            ignored.append(IgnoredFinding(finding, rule))
    return active, ignored

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from vulnscout.models import Package

ALLOWED_OPERATORS = {"==", ">=", "~="}
INCLUDE_PREFIXES = ("-r ", "--requirement ")


class RequirementParseError(ValueError):
    """Raised when a requirements line cannot be scanned safely."""


@dataclass(frozen=True)
class RequirementParseResult:
    packages: list[Package]
    skipped: list[str]


_HASH_OPTION_RE = re.compile(r"(?:^|\s)--hash(?:=|\s+)\S+")


def _logical_lines(content: str):
    pending: list[str] = []
    start = 1
    for lineno, raw in enumerate(content.splitlines(), start=1):
        if not pending:
            start = lineno
        stripped = raw.rstrip()
        if stripped.endswith("\\"):
            pending.append(stripped[:-1].rstrip())
            continue
        if pending:
            pending.append(raw.strip())
            yield start, " ".join(part for part in pending if part)
            pending = []
        else:
            yield lineno, raw
    if pending:
        yield start, " ".join(part for part in pending if part)


def _resolve_version(spec: Requirement, where: str) -> str:
    specs = list(spec.specifier)
    if len(specs) != 1:
        raise RequirementParseError(
            f"{where}: expected exactly one version constraint, got '{spec}'"
        )
    op, version = specs[0].operator, specs[0].version
    if op not in ALLOWED_OPERATORS:
        raise RequirementParseError(
            f"{where}: unsupported operator '{op}' in '{spec}'; "
            f"use one of {sorted(ALLOWED_OPERATORS)}"
        )
    try:
        Version(version)
    except InvalidVersion as exc:
        raise RequirementParseError(f"{where}: invalid version '{version}'") from exc
    # '>=' and '~=' are matched at their lower bound; a patch release above the
    # lower bound is only re-checked by a fresh sync of that exact version.
    return version


def _parse_line(line: str, where: str, allow_unpinned: bool = False) -> Package:
    stripped = line.strip()
    try:
        req = Requirement(stripped)
    except InvalidRequirement as exc:
        raise RequirementParseError(f"{where}: cannot parse '{stripped}': {exc}") from exc
    if req.url:
        raise RequirementParseError(
            f"{where}: URL and VCS requirements cannot be version-checked: '{stripped}'"
        )
    if not list(req.specifier):
        if not allow_unpinned:
            raise RequirementParseError(
                f"{where}: '{stripped}' has no version; pin it or scan the installed "
                "environment with --installed"
            )
        return Package(
            name=canonicalize_name(req.name),
            version="",
            raw_line=stripped,
            extras=tuple(sorted(req.extras)),
            markers=str(req.marker) if req.marker else None,
        )
    version = _resolve_version(req, where)
    return Package(
        name=canonicalize_name(req.name),
        version=version,
        raw_line=stripped,
        extras=tuple(sorted(req.extras)),
        markers=str(req.marker) if req.marker else None,
    )


def _read_includes(
    content: str,
    base_dir: Path,
    stack: tuple[Path, ...],
    allow_includes: bool = True,
    allow_unpinned: bool = False,
) -> RequirementParseResult:
    packages: list[Package] = []
    skipped: list[str] = []
    for lineno, raw in _logical_lines(content):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        line = _HASH_OPTION_RE.sub(" ", line).strip()
        if not line:
            continue
        where = f"{base_dir}/line {lineno}"
        include = next(
            (line[len(p):].strip() for p in INCLUDE_PREFIXES if line.startswith(p)), None
        )
        if include is not None:
            if not allow_includes:
                raise RequirementParseError(
                    f"{where}: -r includes are not allowed in text supplied by an API client"
                )
            target = (base_dir / include).resolve()
            if target in stack:
                chain = " -> ".join(str(p) for p in (*stack, target))
                raise RequirementParseError(f"Circular -r include: {chain}")
            if not target.is_file():
                raise RequirementParseError(f"{where}: included file not found: {target}")
            sub = _read_includes(
                target.read_text(encoding="utf-8"),
                target.parent,
                (*stack, target),
                allow_includes,
                allow_unpinned,
            )
            packages.extend(sub.packages)
            skipped.extend(sub.skipped)
            continue
        option = line.split(None, 1)[0]
        if option in ("-e", "--editable", "-c", "--constraint") or line.startswith(
            ("--editable=", "--constraint=")
        ):
            skipped.append(f"{line} ({where}: editable or constraint line)")
            continue
        if line.startswith("-"):
            continue
        packages.append(_parse_line(line, where, allow_unpinned))
    return RequirementParseResult(packages, skipped)


def parse_requirements_text_report(
    content: str,
    base_dir: Path | None = None,
    allow_includes: bool = True,
    allow_unpinned: bool = False,
) -> RequirementParseResult:
    root = (base_dir or Path.cwd()).resolve()
    return _read_includes(content, root, (), allow_includes, allow_unpinned)


def parse_requirements_text(
    content: str,
    base_dir: Path | None = None,
    allow_includes: bool = True,
    allow_unpinned: bool = False,
) -> list[Package]:
    return parse_requirements_text_report(
        content, base_dir, allow_includes, allow_unpinned
    ).packages


def parse_requirements_report(
    path: Path, allow_includes: bool = True, allow_unpinned: bool = False
) -> RequirementParseResult:
    resolved = path.resolve()
    if not resolved.is_file():
        raise RequirementParseError(f"requirements file not found: {resolved}")
    return _read_includes(
        resolved.read_text(encoding="utf-8"),
        resolved.parent,
        (resolved,),
        allow_includes,
        allow_unpinned,
    )


def parse_requirements(
    path: Path, allow_includes: bool = True, allow_unpinned: bool = False
) -> list[Package]:
    return parse_requirements_report(path, allow_includes, allow_unpinned).packages

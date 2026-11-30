from __future__ import annotations

from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from vulnscout.models import Package

ALLOWED_OPERATORS = {"==", ">=", "~="}
INCLUDE_PREFIXES = ("-r ", "--requirement ")


class RequirementParseError(ValueError):
    """Raised when a requirements line cannot be scanned safely."""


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
) -> tuple[list[Package], list[str]]:
    packages: list[Package] = []
    visited: list[str] = []
    for lineno, raw in enumerate(content.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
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
            sub_packages, sub_notes = _read_includes(
                target.read_text(encoding="utf-8"),
                target.parent,
                (*stack, target),
                allow_includes,
                allow_unpinned,
            )
            packages.extend(sub_packages)
            visited.append(str(target))
            visited.extend(sub_notes)
            continue
        packages.append(_parse_line(line, where, allow_unpinned))
    return packages, visited


def parse_requirements_text(
    content: str,
    base_dir: Path | None = None,
    allow_includes: bool = True,
    allow_unpinned: bool = False,
) -> list[Package]:
    root = (base_dir or Path.cwd()).resolve()
    return _read_includes(content, root, (), allow_includes, allow_unpinned)[0]


def parse_requirements(
    path: Path, allow_includes: bool = True, allow_unpinned: bool = False
) -> list[Package]:
    resolved = path.resolve()
    if not resolved.is_file():
        raise RequirementParseError(f"requirements file not found: {resolved}")
    packages, _ = _read_includes(
        resolved.read_text(encoding="utf-8"),
        resolved.parent,
        (resolved,),
        allow_includes,
        allow_unpinned,
    )
    return packages

"""Load dependencies from any common Python source, resolving what is installed."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from vulnscout.models import Package
from vulnscout.parsing import parse_requirements

INSTALLED_ENV = "installed environment"


class SourceError(ValueError):
    """A dependency source cannot be turned into version-checkable packages."""


@dataclass(frozen=True)
class LoadedSource:
    packages: list[Package]
    kind: str
    path: Path | None = None


def installed_version(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def _exact_version(constraint: str) -> str | None:
    text = (constraint or "").strip()
    if not text:
        return None
    if text.startswith("=="):
        candidate = text[2:].strip()
    elif re.fullmatch(r"\d+(?:\.\d+)*(?:[A-Za-z0-9.+!-]*)", text):
        candidate = text
    else:
        return None
    if not candidate or candidate.endswith(".*"):
        return None
    try:
        Version(candidate)
    except InvalidVersion:
        return None
    return candidate


def _resolve(
    name: str,
    constraint: str,
    raw_line: str,
    where: str,
    resolver,
    extras: tuple[str, ...] = (),
    markers: str | None = None,
) -> Package:
    display = canonicalize_name(name)
    exact = _exact_version(constraint)
    if exact:
        return Package(
            display, exact, raw_line, extras=extras, markers=markers, resolved_from=None
        )
    version = resolver(display)
    if not version:
        raise SourceError(
            f"{where}: {display} is not pinned ({constraint or 'no version'}) and is not "
            "installed in this environment; pin it or use a lockfile"
        )
    return Package(
        display,
        version,
        raw_line,
        extras=extras,
        markers=markers,
        resolved_from=INSTALLED_ENV,
    )


def _dedupe(packages: Iterable[Package]) -> list[Package]:
    best: dict[str, Package] = {}
    for package in packages:
        current = best.get(package.name)
        if current is None or (current.resolved_from and not package.resolved_from):
            best[package.name] = package
    return list(best.values())


def _load_requirements(path: Path, resolver) -> list[Package]:
    parsed = parse_requirements(path, allow_unpinned=True)
    packages = []
    for package in parsed:
        if package.version:
            packages.append(package)
            continue
        packages.append(
            _resolve(
                package.name,
                "",
                package.raw_line,
                str(path),
                resolver,
                package.extras,
                package.markers,
            )
        )
    return _dedupe(packages)


def _requirement_constraint(req: Requirement) -> str:
    specs = list(req.specifier)
    if not specs:
        return ""
    return str(req.specifier)


def _load_pyproject(path: Path, resolver) -> list[Package]:
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise SourceError(f"{path}: cannot read TOML: {exc}") from exc
    where = str(path)
    packages: list[Package] = []

    project = document.get("project", {})
    for raw in project.get("dependencies", []):
        try:
            req = Requirement(raw)
        except InvalidRequirement as exc:
            raise SourceError(f"{where}: cannot parse dependency '{raw}': {exc}") from exc
        if req.url:
            raise SourceError(f"{where}: URL dependencies cannot be checked: '{raw}'")
        packages.append(
            _resolve(
                req.name,
                _requirement_constraint(req),
                raw,
                where,
                resolver,
                tuple(sorted(req.extras)),
                str(req.marker) if req.marker else None,
            )
        )

    poetry = document.get("tool", {}).get("poetry", {})
    sections = [poetry.get("dependencies", {})]
    sections.append(poetry.get("dev-dependencies", {}))
    for group in poetry.get("group", {}).values():
        if isinstance(group, dict):
            sections.append(group.get("dependencies", {}))
    for section in sections:
        for name, value in (section or {}).items():
            if canonicalize_name(name) == "python":
                continue
            if isinstance(value, str):
                constraint = value
            elif isinstance(value, dict):
                if {"git", "path", "url"} & set(value):
                    continue
                constraint = str(value.get("version", ""))
            else:
                continue
            packages.append(
                _resolve(str(name), constraint, f"{name} = {constraint!r}", where, resolver)
            )
    return _dedupe(packages)


def _load_poetry_lock(path: Path) -> list[Package]:
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    return _dedupe(
        Package(
            canonicalize_name(entry["name"]),
            str(entry["version"]),
            f"{entry['name']}=={entry['version']}",
        )
        for entry in document.get("package", [])
        if entry.get("name") and entry.get("version")
    )


def _load_uv_lock(path: Path) -> list[Package]:
    document = tomllib.loads(path.read_text(encoding="utf-8"))
    packages = []
    for entry in document.get("package", []):
        if not entry.get("name") or not entry.get("version"):
            continue
        source = entry.get("source") or {}
        if {"editable", "directory", "virtual"} & set(source):
            continue
        packages.append(
            Package(
                canonicalize_name(entry["name"]),
                str(entry["version"]),
                f"{entry['name']}=={entry['version']}",
            )
        )
    return _dedupe(packages)


def _load_pipfile_lock(path: Path) -> list[Package]:
    document = json.loads(path.read_text(encoding="utf-8"))
    packages = []
    for section in ("default", "develop"):
        for name, entry in (document.get(section) or {}).items():
            version = str((entry or {}).get("version", ""))
            if not version.startswith("=="):
                continue
            packages.append(
                Package(
                    canonicalize_name(name),
                    version[2:],
                    f"{name}{version}",
                )
            )
    return _dedupe(packages)


def load_dependencies(path: Path, resolver=installed_version) -> LoadedSource:
    path = Path(path)
    if not path.is_file():
        raise SourceError(f"dependency file not found: {path}")
    lower = path.name.lower()
    if lower.startswith("pyproject") and lower.endswith(".toml"):
        return LoadedSource(_load_pyproject(path, resolver), "pyproject", path)
    if lower == "poetry.lock":
        return LoadedSource(_load_poetry_lock(path), "poetry.lock", path)
    if lower == "uv.lock":
        return LoadedSource(_load_uv_lock(path), "uv.lock", path)
    if lower == "pipfile.lock":
        return LoadedSource(_load_pipfile_lock(path), "pipfile.lock", path)
    return LoadedSource(_load_requirements(path, resolver), "requirements", path)


def scan_installed(distributions=None) -> list[Package]:
    source = distributions if distributions is not None else metadata.distributions()
    packages = []
    for distribution in source:
        name = distribution.metadata.get("Name")
        version = distribution.version
        if not name or not version:
            continue
        packages.append(
            Package(
                canonicalize_name(name),
                version,
                f"{name}=={version}",
                resolved_from=INSTALLED_ENV,
            )
        )
    return _dedupe(packages)

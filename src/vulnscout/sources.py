"""Load dependencies from any common Python source, resolving what is installed."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path

from packaging.markers import InvalidMarker, Marker, default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version

from vulnscout.matching import parse_semver
from vulnscout.models import Package, normalize_name
from vulnscout.parsing import parse_requirements, parse_requirements_text

INSTALLED_ENV = "installed environment"


class SourceError(ValueError):
    """A dependency source cannot be turned into version-checkable packages."""


@dataclass(frozen=True)
class LoadedSource:
    packages: list[Package]
    kind: str
    path: Path | None = None
    skipped: tuple[str, ...] = ()


def installed_version(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def _read_toml(path: Path) -> dict:
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise SourceError(f"{path}: cannot read TOML: {exc}") from exc
    if not isinstance(document, dict):
        raise SourceError(f"{path}: expected a TOML table")
    return document


def _read_json(path: Path) -> dict:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SourceError(f"{path}: cannot read JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise SourceError(f"{path}: expected a JSON object")
    return document


def _locked_version(name: str, version: str, where: str) -> str:
    try:
        Version(str(version))
    except InvalidVersion as exc:
        raise SourceError(f"{where}: {name} has an invalid locked version {version!r}") from exc
    return str(version)


def _exact_version(constraint: str, where: str, name: str) -> str | None:
    text = (constraint or "").strip()
    if not text:
        return None
    if text.startswith("==="):
        candidate = text[3:].strip()
        try:
            Version(candidate)
        except InvalidVersion as exc:
            raise SourceError(
                f"{where}: {name} uses arbitrary equality '==={candidate}', which cannot be "
                "matched against published versions"
            ) from exc
        return candidate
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
    display = normalize_name(name, "PyPI")
    exact = _exact_version(constraint, where, display)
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
    """One entry per ecosystem, name and version. A pinned entry wins over a guess."""
    best: dict[tuple[str, str, str], Package] = {}
    for package in packages:
        key = (package.ecosystem, package.name, package.version)
        current = best.get(key)
        if current is None or (current.resolved_from and not package.resolved_from):
            best[key] = package
    return list(best.values())


def _marker_allows(marker: str | None, where: str) -> bool:
    if not marker:
        return True
    try:
        return Marker(marker).evaluate(default_environment())
    except InvalidMarker as exc:
        raise SourceError(f"{where}: invalid environment marker {marker!r}") from exc


def _load_requirements(path: Path, resolver) -> tuple[list[Package], list[str]]:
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
    return _dedupe(packages), []


def _requirement_constraint(req: Requirement) -> str:
    specs = list(req.specifier)
    if not specs:
        return ""
    return str(req.specifier)


def _load_pyproject(path: Path, resolver) -> tuple[list[Package], list[str]]:
    document = _read_toml(path)
    where = str(path)
    packages: list[Package] = []

    project = document.get("project", {})
    for raw in project.get("dependencies") or []:
        try:
            req = Requirement(raw)
        except InvalidRequirement as exc:
            raise SourceError(f"{where}: cannot parse dependency '{raw}': {exc}") from exc
        if req.url:
            raise SourceError(f"{where}: URL dependencies cannot be checked: '{raw}'")
        marker = str(req.marker) if req.marker else None
        if not _marker_allows(marker, where):
            continue
        packages.append(
            _resolve(
                req.name,
                _requirement_constraint(req),
                raw,
                where,
                resolver,
                tuple(sorted(req.extras)),
                marker,
            )
        )

    poetry = document.get("tool", {}).get("poetry", {})
    skipped: list[str] = []
    sections = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
    for group in (poetry.get("group") or {}).values():
        if isinstance(group, dict):
            sections.append(group.get("dependencies"))
    for section in sections:
        if not isinstance(section, dict):
            continue
        for name, value in section.items():
            display = normalize_name(str(name), "PyPI")
            if display == "python":
                continue
            if isinstance(value, str):
                constraint = value
                marker = None
            elif isinstance(value, dict):
                if {"git", "path", "url"} & set(value):
                    skipped.append(f"{display} ({where}: git, path or url dependency)")
                    continue
                constraint = str(value.get("version", ""))
                marker = value.get("markers")
            elif isinstance(value, list):
                skipped.append(f"{display} ({where}: multiple platform constraints)")
                continue
            else:
                skipped.append(f"{display} ({where}: unsupported dependency entry)")
                continue
            if not _marker_allows(marker, where):
                continue
            packages.append(
                _resolve(
                    display,
                    constraint,
                    f"{name} = {constraint!r}",
                    where,
                    resolver,
                    (),
                    marker,
                )
            )
    return _dedupe(packages), skipped


def _load_poetry_lock(path: Path) -> tuple[list[Package], list[str]]:
    document = _read_toml(path)
    packages = []
    for entry in document.get("package") or []:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        name = entry["name"]
        version = _locked_version(name, entry.get("version", ""), str(path))
        packages.append(Package(normalize_name(name, "PyPI"), version, f"{name}=={version}"))
    return _dedupe(packages), []


def _load_uv_lock(path: Path) -> tuple[list[Package], list[str]]:
    document = _read_toml(path)
    packages = []
    skipped: list[str] = []
    for entry in document.get("package") or []:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        name = normalize_name(entry["name"], "PyPI")
        source = entry.get("source") or {}
        if {"editable", "directory", "virtual"} & set(source):
            skipped.append(f"{name} ({path}: local or virtual package)")
            continue
        version = _locked_version(name, entry.get("version", ""), str(path))
        packages.append(Package(name, version, f"{name}=={version}"))
    return _dedupe(packages), skipped


def _load_pipfile_lock(path: Path) -> tuple[list[Package], list[str]]:
    document = _read_json(path)
    packages = []
    skipped: list[str] = []
    for section in ("default", "develop"):
        for name, entry in (document.get(section) or {}).items():
            if not isinstance(entry, dict):
                skipped.append(f"{name} ({path}: unsupported entry)")
                continue
            version = str(entry.get("version", ""))
            if not version.startswith("=="):
                skipped.append(f"{name} ({path}: no pinned version)")
                continue
            pinned = _locked_version(name, version[2:], str(path))
            packages.append(Package(normalize_name(name, "PyPI"), pinned, f"{name}=={pinned}"))
    return _dedupe(packages), skipped


def _package_lock_from_document(
    document: dict, path: str
) -> tuple[list[Package], list[str]]:
    packages: list[Package] = []
    skipped: list[str] = []
    nodes = document.get("packages")
    if isinstance(nodes, dict):
        for key, entry in nodes.items():
            if key == "":
                continue
            if not isinstance(entry, dict):
                skipped.append(f"{key} ({path}: unsupported entry)")
                continue
            label = str(entry.get("name") or key.rsplit("node_modules/", 1)[-1])
            if entry.get("link") or "node_modules/" not in key:
                skipped.append(f"{label} ({path}: linked or workspace package)")
                continue
            version = str(entry.get("version", ""))
            if parse_semver(version) is None:
                skipped.append(f"{label} ({path}: missing or non-SemVer version {version!r})")
                continue
            name = normalize_name(label, "npm")
            packages.append(Package(name, version, f"{label}@{version}", ecosystem="npm"))
    dependencies = document.get("dependencies")
    if isinstance(dependencies, dict) and not isinstance(nodes, dict):
        stack: list[dict] = [dependencies]
        while stack:
            mapping = stack.pop()
            for raw_name, entry in mapping.items():
                if not isinstance(entry, dict):
                    skipped.append(f"{raw_name} ({path}: unsupported entry)")
                    continue
                label = str(raw_name)
                version = str(entry.get("version", ""))
                if parse_semver(version) is None:
                    skipped.append(
                        f"{label} ({path}: missing or non-SemVer version {version!r})"
                    )
                else:
                    name = normalize_name(label, "npm")
                    packages.append(
                        Package(name, version, f"{label}@{version}", ecosystem="npm")
                    )
                nested = entry.get("dependencies")
                if isinstance(nested, dict):
                    stack.append(nested)
    if not packages and not skipped:
        raise SourceError(f"{path}: no npm packages found")
    return _dedupe(packages), list(dict.fromkeys(skipped))


def _go_sum_from_text(text: str, path: str) -> tuple[list[Package], list[str]]:
    packages: list[Package] = []
    skipped: list[str] = []
    lines = text.splitlines()
    for raw in lines:
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            skipped.append(f"{line} ({path}: malformed line)")
            continue
        module, version = parts[0], parts[1]
        if version.endswith("/go.mod"):
            version = version[: -len("/go.mod")]
        if parse_semver(version, allow_v_prefix=True) is None:
            skipped.append(f"{module} ({path}: non-SemVer version {version!r})")
            continue
        packages.append(
            Package(
                normalize_name(module, "Go"),
                version,
                f"{module} {version}",
                ecosystem="Go",
            )
        )
    return _dedupe(packages), list(dict.fromkeys(skipped))


def _load_package_lock(path: Path) -> tuple[list[Package], list[str]]:
    return _package_lock_from_document(_read_json(path), str(path))


def _load_go_sum(path: Path) -> tuple[list[Package], list[str]]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SourceError(f"{path}: cannot read file: {exc}") from exc
    return _go_sum_from_text(text, str(path))


def load_dependencies_text(
    content: str, filename: str = "requirements.txt"
) -> LoadedSource:
    name = filename.lower()
    if name.startswith("package-lock") and name.endswith(".json"):
        try:
            document = json.loads(content)
        except ValueError as exc:
            raise SourceError(f"{filename}: cannot read JSON: {exc}") from exc
        if not isinstance(document, dict):
            raise SourceError(f"{filename}: expected a JSON object")
        packages, skipped = _package_lock_from_document(document, filename)
        return LoadedSource(packages, "package-lock.json", None, tuple(skipped))
    if name == "go.sum":
        packages, skipped = _go_sum_from_text(content, filename)
        return LoadedSource(packages, "go.sum", None, tuple(skipped))
    packages = parse_requirements_text(content, allow_includes=False)
    return LoadedSource(packages, "requirements", None)


def load_dependencies(path: Path, resolver=installed_version) -> LoadedSource:
    path = Path(path)
    if not path.is_file():
        raise SourceError(f"dependency file not found: {path}")
    name = path.name.lower()
    if name.startswith("package-lock") and name.endswith(".json"):
        packages, skipped = _load_package_lock(path)
        return LoadedSource(packages, "package-lock.json", path, tuple(skipped))
    if name == "go.sum":
        packages, skipped = _load_go_sum(path)
        return LoadedSource(packages, "go.sum", path, tuple(skipped))
    parsers = {
        "pyproject.toml": ("pyproject", _load_pyproject),
        "poetry.lock": ("poetry.lock", _load_poetry_lock),
        "uv.lock": ("uv.lock", _load_uv_lock),
        "pipfile.lock": ("pipfile.lock", _load_pipfile_lock),
    }
    if name in parsers:
        kind, parser = parsers[name]
        if kind == "pyproject":
            packages, skipped = parser(path, resolver)
        else:
            packages, skipped = parser(path)
        return LoadedSource(packages, kind, path, tuple(skipped))
    packages, skipped = _load_requirements(path, resolver)
    return LoadedSource(packages, "requirements", path, tuple(skipped))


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
                normalize_name(name, "PyPI"),
                version,
                f"{name}=={version}",
                resolved_from=INSTALLED_ENV,
            )
        )
    return _dedupe(packages)

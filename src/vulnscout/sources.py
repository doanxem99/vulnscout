"""Load dependencies from any common Python source, resolving what is installed."""

from __future__ import annotations

import json
import re
import tempfile
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path

from packaging.markers import InvalidMarker, Marker, default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version

from vulnscout.matching import parse_semver, valid_packagist_version
from vulnscout.models import Package, normalize_name
from vulnscout.parsing import (
    parse_requirements_report,
    parse_requirements_text_report,
)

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



def _toml_text(content: str, label: str) -> dict:
    try:
        document = tomllib.loads(content)
    except tomllib.TOMLDecodeError as exc:
        raise SourceError(f"{label}: cannot read TOML: {exc}") from exc
    if not isinstance(document, dict):
        raise SourceError(f"{label}: expected a TOML table")
    return document


def _json_text(content: str, label: str) -> dict:
    try:
        document = json.loads(content)
    except ValueError as exc:
        raise SourceError(f"{label}: cannot read JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise SourceError(f"{label}: expected a JSON object")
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
    try:
        installed = Version(version)
        matches = not constraint or SpecifierSet(constraint).contains(
            installed, prereleases=True
        )
    except (InvalidVersion, InvalidSpecifier):
        matches = True
    if not matches:
        raise SourceError(
            f"{where}: {display} is installed as {version}, which does not satisfy "
            f"'{constraint}'; pin it or sync the environment"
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


def _requirements_packages(report, where: str, resolver) -> list[Package]:
    packages: list[Package] = []
    for package in report.packages:
        if package.version:
            req = Requirement(package.raw_line)
            specs = list(req.specifier)
            if any(spec.operator in (">=", "~=") for spec in specs):
                packages.append(
                    _resolve(
                        package.name,
                        str(req.specifier),
                        package.raw_line,
                        where,
                        resolver,
                        package.extras,
                        package.markers,
                    )
                )
            else:
                packages.append(package)
            continue
        packages.append(
            _resolve(
                package.name,
                "",
                package.raw_line,
                where,
                resolver,
                package.extras,
                package.markers,
            )
        )
    return _dedupe(packages)


def _load_requirements(path: Path, resolver) -> tuple[list[Package], list[str]]:
    report = parse_requirements_report(path, allow_unpinned=True)
    return _requirements_packages(report, str(path), resolver), report.skipped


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


def _poetry_lock_text(content: str, where: str) -> tuple[list[Package], list[str]]:
    document = _toml_text(content, where)
    packages = []
    for entry in document.get("package") or []:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        name = entry["name"]
        version = _locked_version(name, entry.get("version", ""), where)
        packages.append(Package(normalize_name(name, "PyPI"), version, f"{name}=={version}"))
    return _dedupe(packages), []


def _uv_lock_text(content: str, where: str) -> tuple[list[Package], list[str]]:
    document = _toml_text(content, where)
    packages = []
    skipped: list[str] = []
    for entry in document.get("package") or []:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        name = normalize_name(entry["name"], "PyPI")
        source = entry.get("source") or {}
        if {"editable", "directory", "virtual"} & set(source):
            skipped.append(f"{name} ({where}: local or virtual package)")
            continue
        version = _locked_version(name, entry.get("version", ""), where)
        packages.append(Package(name, version, f"{name}=={version}"))
    return _dedupe(packages), skipped


def _pipfile_lock_text(content: str, where: str) -> tuple[list[Package], list[str]]:
    document = _json_text(content, where)
    packages = []
    skipped: list[str] = []
    for section in ("default", "develop"):
        for name, entry in (document.get(section) or {}).items():
            if not isinstance(entry, dict):
                skipped.append(f"{name} ({where}: unsupported entry)")
                continue
            version = str(entry.get("version", ""))
            if not version.startswith("=="):
                skipped.append(f"{name} ({where}: no pinned version)")
                continue
            pinned = _locked_version(name, version[2:], where)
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
            continue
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


def _npm_name_from_selector(selector: str) -> str:
    selector = selector.strip().strip('"')
    selector = selector.split(",", 1)[0].strip()
    if "npm:" in selector:
        # Yarn Berry protocol "name@npm:^1.2.3" or alias "alias@npm:real@^4".
        prefix, remainder = selector.split("npm:", 1)
        if "@" in remainder[1:]:
            return remainder.rsplit("@", 1)[0]
        return prefix.rstrip("@") or selector
    if selector.startswith("@"):
        index = selector.find("@", 1)
        return selector[:index] if index > 0 else selector
    return selector.split("@", 1)[0]


def _yarn_parts(text: str, label: str) -> tuple[list[Package], list[str]]:
    lines = text.splitlines()
    packages: list[Package] = []
    skipped: list[str] = []
    current: str | None = None
    version: str | None = None

    def flush() -> None:
        nonlocal current, version
        if current is None:
            return
        if version is None:
            skipped.append(f"{current} ({label}: no locked version)")
        elif parse_semver(version) is None:
            skipped.append(f"{current} ({label}: non-SemVer version {version!r})")
        else:
            name = _npm_name_from_selector(current)
            packages.append(
                Package(
                    normalize_name(name, "npm"),
                    version,
                    f"{name}@{version}",
                    ecosystem="npm",
                )
            )
        current = None
        version = None

    for raw in lines:
        if not raw.strip():
            continue
        if not raw.startswith((" ", "\t")):
            flush()
            stripped = raw.strip()
            if stripped == "__metadata:" or stripped.startswith("#"):
                continue
            if stripped.endswith(":"):
                key = stripped[:-1].strip()
                if not key:
                    continue
                if any(marker in key for marker in ("workspace:", "file:", "link:", "portal:")):
                    skipped.append(f"{key} ({label}: workspace or linked dependency)")
                    continue
                current = key
            continue
        if current is not None and version is None:
            stripped = raw.strip()
            match = re.match(r'version\s+"([^"]+)"$', stripped) or re.match(
                r'version:\s*"?([^"\s]+)"?$', stripped
            )
            if match:
                version = match.group(1)
    flush()
    return _dedupe(packages), list(dict.fromkeys(skipped))


def _pnpm_key(key: str) -> tuple[str, str] | None:
    text = key.strip().strip("'\"")
    text = re.sub(r"\(.*\)$", "", text)
    if not text or text.startswith("."):
        return None
    if text.startswith("/"):
        body = text[1:]
        if body.startswith("@"):
            at = body.rfind("@")
            if at > 0:
                name, version = body[:at], body[at + 1 :]
            elif "/" in body:
                name, version = body.rsplit("/", 1)
            else:
                return None
        elif "/" in body:
            name, version = body.rsplit("/", 1)
        elif "@" in body:
            name, version = body.rsplit("@", 1)
        else:
            return None
    else:
        if "@" not in text:
            return None
        name, version = text.rsplit("@", 1)
    version = version.split("_", 1)[0]
    return name, version


def _pnpm_parts(text: str, label: str) -> tuple[list[Package], list[str]]:
    packages: list[Package] = []
    skipped: list[str] = []
    in_packages = False
    for raw in text.splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent == 0:
            in_packages = raw.strip() == "packages:"
            continue
        if not in_packages or indent != 2 or not raw.rstrip().endswith(":"):
            continue
        key = raw.strip()[:-1]
        parsed = _pnpm_key(key)
        if parsed is None:
            skipped.append(f"{key} ({label}: unsupported package key)")
            continue
        name, version = parsed
        if any(marker in key for marker in ("file:", "link:", "workspace:")):
            skipped.append(f"{name} ({label}: workspace or linked dependency)")
            continue
        if parse_semver(version) is None:
            skipped.append(f"{name} ({label}: non-SemVer version {version!r})")
            continue
        packages.append(
            Package(
                normalize_name(name, "npm"),
                version,
                f"{name}@{version}",
                ecosystem="npm",
            )
        )
    return _dedupe(packages), list(dict.fromkeys(skipped))


def _load_yarn_lock(path: Path) -> tuple[list[Package], list[str]]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SourceError(f"{path}: cannot read file: {exc}") from exc
    return _yarn_parts(text, str(path))


def _load_pnpm_lock(path: Path) -> tuple[list[Package], list[str]]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SourceError(f"{path}: cannot read file: {exc}") from exc
    return _pnpm_parts(text, str(path))


def _cargo_parts(document: dict, label: str) -> tuple[list[Package], list[str]]:
    packages: list[Package] = []
    skipped: list[str] = []
    for entry in document.get("package") or []:
        if not isinstance(entry, dict) or not entry.get("name"):
            continue
        name = str(entry["name"])
        source = str(entry.get("source", ""))
        if source != "registry+https://github.com/rust-lang/crates.io-index":
            skipped.append(f"{name} ({label}: non-crates.io or local package)")
            continue
        version = str(entry.get("version", ""))
        if parse_semver(version) is None:
            skipped.append(f"{name} ({label}: non-SemVer version {version!r})")
            continue
        packages.append(
            Package(
                normalize_name(name, "crates.io"),
                version,
                f"{name}@{version}",
                ecosystem="crates.io",
            )
        )
    return _dedupe(packages), list(dict.fromkeys(skipped))


def _gemfile_parts(text: str, label: str) -> tuple[list[Package], list[str]]:
    lines = text.splitlines()
    platforms: list[str] = []
    in_platforms = False
    for raw in lines:
        if raw.strip() and not raw.startswith(" "):
            in_platforms = raw.strip() == "PLATFORMS"
            continue
        if in_platforms and raw.strip():
            platforms.append(raw.strip())
    platforms.sort(key=len, reverse=True)

    packages: list[Package] = []
    skipped: list[str] = []
    section: str | None = None
    in_specs = False
    for raw in lines:
        if not raw.strip():
            continue
        if not raw.startswith(" "):
            section = raw.strip()
            in_specs = False
            continue
        stripped = raw.strip()
        if stripped == "specs:":
            in_specs = True
            continue
        if not in_specs or section not in ("GEM", "GIT", "PATH"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if indent != 4:
            continue
        match = re.match(r"([A-Za-z0-9_.\-]+) \(([^)]+)\)", stripped)
        if not match:
            skipped.append(f"{stripped} ({label}: unsupported spec line)")
            continue
        name, raw_version = match.group(1), match.group(2)
        if section != "GEM":
            skipped.append(f"{name} ({label}: {section.lower()} dependency)")
            continue
        version = raw_version
        for platform in platforms:
            suffix = f"-{platform}"
            if version.endswith(suffix):
                version = version[: -len(suffix)]
                break
        else:
            if "-" in version:
                suffix = version.split("-", 1)[1]
                if any(suffix.startswith(platform) for platform in platforms):
                    version = version.split("-", 1)[0]
        if "-" in version:
            skipped.append(f"{name} ({label}: unknown platform suffix in {raw_version!r})")
            continue
        if not re.match(r"^[0-9][0-9A-Za-z.]*$", version):
            skipped.append(f"{name} ({label}: unsupported version {version!r})")
            continue
        packages.append(
            Package(
                normalize_name(name, "RubyGems"),
                version,
                f"{name} ({version})",
                ecosystem="RubyGems",
            )
        )
    return _dedupe(packages), list(dict.fromkeys(skipped))


def _load_cargo_lock(path: Path) -> tuple[list[Package], list[str]]:
    return _cargo_parts(_read_toml(path), str(path))


def _load_gemfile_lock(path: Path) -> tuple[list[Package], list[str]]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SourceError(f"{path}: cannot read file: {exc}") from exc
    return _gemfile_parts(text, str(path))


def _composer_parts(document: dict, label: str) -> tuple[list[Package], list[str]]:
    packages: list[Package] = []
    skipped: list[str] = []
    seen_section = False
    for section in ("packages", "packages-dev"):
        entries = document.get(section)
        if entries is None:
            continue
        if not isinstance(entries, list):
            raise SourceError(f"{label}: '{section}' must be a list")
        seen_section = True
        for entry in entries:
            if not isinstance(entry, dict) or not entry.get("name"):
                skipped.append(f"{section} entry ({label}: unsupported entry)")
                continue
            name = str(entry["name"])
            version = str(entry.get("version", ""))
            if not version or version.startswith("dev-"):
                skipped.append(f"{name} ({label}: branch or missing version)")
                continue
            if not valid_packagist_version(version):
                skipped.append(f"{name} ({label}: unsupported version {version!r})")
                continue
            packages.append(
                Package(
                    normalize_name(name, "Packagist"),
                    version,
                    f"{name} {version}",
                    ecosystem="Packagist",
                )
            )
    if not seen_section:
        raise SourceError(f"{label}: no packages or packages-dev section")
    return _dedupe(packages), list(dict.fromkeys(skipped))


def _load_composer_lock(path: Path) -> tuple[list[Package], list[str]]:
    return _composer_parts(_read_json(path), str(path))


def _load_package_lock(path: Path) -> tuple[list[Package], list[str]]:
    return _package_lock_from_document(_read_json(path), str(path))


def _load_go_sum(path: Path) -> tuple[list[Package], list[str]]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SourceError(f"{path}: cannot read file: {exc}") from exc
    return _go_sum_from_text(text, str(path))


def _load_source(
    content: str,
    name: str,
    label: str,
    path: Path | None,
    resolver=installed_version,
) -> LoadedSource:
    if name.startswith("package-lock") and name.endswith(".json"):
        packages, skipped = _package_lock_from_document(_json_text(content, label), label)
        return LoadedSource(packages, "package-lock.json", path, tuple(skipped))
    if name.startswith("yarn") and name.endswith(".lock"):
        packages, skipped = _yarn_parts(content, label)
        return LoadedSource(packages, "yarn.lock", path, tuple(skipped))
    if name.startswith("pnpm-lock") and name.endswith((".yaml", ".yml")):
        packages, skipped = _pnpm_parts(content, label)
        return LoadedSource(packages, "pnpm-lock.yaml", path, tuple(skipped))
    if name == "go.sum":
        packages, skipped = _go_sum_from_text(content, label)
        return LoadedSource(packages, "go.sum", path, tuple(skipped))
    if name == "cargo.lock":
        packages, skipped = _cargo_parts(_toml_text(content, label), label)
        return LoadedSource(packages, "Cargo.lock", path, tuple(skipped))
    if name == "gemfile.lock":
        packages, skipped = _gemfile_parts(content, label)
        return LoadedSource(packages, "Gemfile.lock", path, tuple(skipped))
    if name == "composer.lock":
        packages, skipped = _composer_parts(_json_text(content, label), label)
        return LoadedSource(packages, "composer.lock", path, tuple(skipped))
    text_loaders = {
        "poetry.lock": ("poetry.lock", _poetry_lock_text),
        "uv.lock": ("uv.lock", _uv_lock_text),
        "pipfile.lock": ("pipfile.lock", _pipfile_lock_text),
    }
    if name in text_loaders:
        kind, loader = text_loaders[name]
        packages, skipped = loader(content, label)
        return LoadedSource(packages, kind, path, tuple(skipped))
    if name == "pyproject.toml":
        if path is None:
            raise SourceError(
                f"{label}: pyproject.toml needs an installed environment to resolve ranges; "
                "upload poetry.lock, uv.lock, Pipfile.lock or requirements.txt instead"
            )
        packages, skipped = _load_pyproject(path, resolver)
        return LoadedSource(packages, "pyproject", path, tuple(skipped))
    report = parse_requirements_text_report(
        content,
        base_dir=path.parent if path is not None else None,
        allow_includes=path is not None,
        allow_unpinned=path is not None,
    )
    packages = _requirements_packages(report, label, resolver)
    return LoadedSource(packages, "requirements", path, tuple(report.skipped))


def load_dependencies_text(
    content: str, filename: str = "requirements.txt", resolver=installed_version
) -> LoadedSource:
    return _load_source(content, filename.lower(), filename, None, resolver)


def load_dependencies(path: Path, resolver=installed_version) -> LoadedSource:
    path = Path(path)
    if not path.is_file():
        raise SourceError(f"dependency file not found: {path}")
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SourceError(f"{path}: cannot read file: {exc}") from exc
    return _load_source(content, path.name.lower(), str(path), path, resolver)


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

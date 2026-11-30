import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from vulnscout.sources import (
    INSTALLED_ENV,
    SourceError,
    load_dependencies,
    scan_installed,
)

FIXTURES = Path(__file__).parent / "fixtures" / "sources"


def fake(versions: dict[str, str]):
    return lambda name: versions.get(name)


def test_pyproject_pep621_keeps_pins_and_resolves_ranges():
    loaded = load_dependencies(FIXTURES / "pyproject-pep621.toml", fake({"anyio": "4.16.0"}))
    assert loaded.kind == "pyproject"
    by_name = {p.name: p for p in loaded.packages}
    assert by_name["requests"].version == "2.25.0"
    assert by_name["requests"].resolved_from is None
    assert by_name["anyio"].version == "4.16.0"
    assert by_name["anyio"].resolved_from == INSTALLED_ENV
    assert by_name["pyspark"].version == "2.4.0"
    assert by_name["pyspark"].extras == ("extra",)
    assert by_name["pyspark"].markers == 'python_version >= "3.8"'


def test_pyproject_poetry_groups_and_skips_python_and_path_deps():
    loaded = load_dependencies(
        FIXTURES / "pyproject-poetry.toml", fake({"requests": "2.32.4", "pytest": "9.2.0"})
    )
    by_name = {p.name: p for p in loaded.packages}
    assert set(by_name) == {"requests", "pyyaml", "pytest"}
    assert by_name["pyyaml"].version == "5.3.1"
    assert by_name["requests"].resolved_from == INSTALLED_ENV
    assert by_name["pytest"].resolved_from == INSTALLED_ENV


def test_unresolvable_range_names_the_package(tmp_path: Path):
    project = tmp_path / "pyproject.toml"
    project.write_text(
        '[project]\nname = "x"\ndependencies = ["flask>=2"]\n', encoding="utf-8"
    )
    with pytest.raises(SourceError, match="flask"):
        load_dependencies(project, fake({}))


def test_poetry_lock_versions_are_authoritative():
    loaded = load_dependencies(FIXTURES / "poetry.lock", fake({"requests": "9.9.9"}))
    by_name = {p.name: p.version for p in loaded.packages}
    assert by_name == {"requests": "2.25.0", "pyyaml": "5.3.1"}


def test_uv_lock_skips_the_workspace_root():
    loaded = load_dependencies(FIXTURES / "uv.lock", fake({}))
    assert loaded.kind == "uv.lock"
    assert {p.name for p in loaded.packages} == {"requests", "pyspark"}


def test_pipfile_lock_reads_default_and_develop():
    loaded = load_dependencies(FIXTURES / "Pipfile.lock", fake({}))
    assert loaded.kind == "pipfile.lock"
    versions = {p.name: p.version for p in loaded.packages}
    assert versions == {"requests": "2.25.0", "urllib3": "1.26.4", "pytest": "9.2.0"}


def test_requirements_file_resolves_unpinned_from_environment():
    loaded = load_dependencies(
        FIXTURES / "requirements-unpinned.txt", fake({"requests": "2.25.0", "urllib3": "1.26.4"})
    )
    assert loaded.kind == "requirements"
    by_name = {p.name: p for p in loaded.packages}
    # A bare name resolves from the environment; ">=1.26" keeps its lower bound.
    assert by_name["requests"].version == "2.25.0"
    assert by_name["requests"].resolved_from == INSTALLED_ENV
    assert by_name["urllib3"].version == "1.26"
    assert by_name["urllib3"].resolved_from is None


def test_missing_file_is_a_source_error(tmp_path: Path):
    with pytest.raises(SourceError, match="not found"):
        load_dependencies(tmp_path / "missing.txt")


def test_scan_installed_marks_provenance_and_dedupes():
    distributions = [
        SimpleNamespace(metadata={"Name": "requests"}, version="2.25.0"),
        SimpleNamespace(metadata={"Name": "Requests"}, version="2.25.0"),
        SimpleNamespace(metadata={"Name": "PyYAML"}, version="5.3.1"),
        SimpleNamespace(metadata={"Name": ""}, version="1.0"),
    ]
    packages = scan_installed(distributions)
    assert {(p.name, p.version) for p in packages} == {
        ("requests", "2.25.0"),
        ("pyyaml", "5.3.1"),
    }
    assert all(p.resolved_from == INSTALLED_ENV for p in packages)

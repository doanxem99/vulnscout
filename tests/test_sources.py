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
    loaded = load_dependencies(FIXTURES / "pep621" / "pyproject.toml", fake({"anyio": "4.16.0"}))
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
        FIXTURES / "poetry" / "pyproject.toml",
        fake({"requests": "2.32.4", "pytest": "9.2.0"}),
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


def test_pyproject_skips_inactive_markers():
    loaded = load_dependencies(FIXTURES / "pep621" / "pyproject.toml", fake({"anyio": "4.16.0"}))
    assert "legacy-dep" not in {p.name for p in loaded.packages}


def test_poetry_reports_unsupported_path_dependency():
    loaded = load_dependencies(
        FIXTURES / "poetry" / "pyproject.toml", fake({"requests": "2.32.4", "pytest": "9.2.0"})
    )
    assert any("local-lib" in item for item in loaded.skipped)


def test_uv_lock_reports_the_local_root_as_skipped():
    loaded = load_dependencies(FIXTURES / "uv.lock", fake({}))
    assert any("demo-app" in item for item in loaded.skipped)


def test_two_locked_versions_of_one_package_are_both_kept(tmp_path: Path):
    lock = tmp_path / "uv.lock"
    lock.write_text(
        """
version = 1
[[package]]
name = "demo"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "urllib3"
version = "1.26.4"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "urllib3"
version = "2.2.1"
source = { registry = "https://pypi.org/simple" }
""",
        encoding="utf-8",
    )
    loaded = load_dependencies(lock, fake({}))
    versions = sorted(p.version for p in loaded.packages if p.name == "urllib3")
    assert versions == ["1.26.4", "2.2.1"]


def test_arbitrary_equality_is_kept_when_it_is_a_valid_version(tmp_path: Path):
    project = tmp_path / "pyproject.toml"
    project.write_text(
        '[project]\nname = "x"\ndependencies = ["flask===3.0.0"]\n', encoding="utf-8"
    )
    loaded = load_dependencies(project, fake({}))
    assert [(p.name, p.version) for p in loaded.packages] == [("flask", "3.0.0")]


def test_arbitrary_equality_with_a_non_version_is_refused(tmp_path: Path):
    project = tmp_path / "pyproject.toml"
    project.write_text(
        '[project]\nname = "x"\ndependencies = ["flask===latest"]\n', encoding="utf-8"
    )
    with pytest.raises(SourceError, match="arbitrary equality"):
        load_dependencies(project, fake({}))


def test_invalid_locked_version_is_refused(tmp_path: Path):
    lock = tmp_path / "poetry.lock"
    lock.write_text(
        '[[package]]\nname = "requests"\nversion = "not-a-version"\n', encoding="utf-8"
    )
    with pytest.raises(SourceError, match="invalid locked version"):
        load_dependencies(lock, fake({}))


def test_pipfile_unsupported_entry_is_reported_not_dropped(tmp_path: Path):
    lock = tmp_path / "Pipfile.lock"
    lock.write_text(
        '{"default": {"gitdep": {"git": "https://example.com/repo.git"}}}', encoding="utf-8"
    )
    loaded = load_dependencies(lock, fake({}))
    assert loaded.packages == []
    assert any("gitdep" in item for item in loaded.skipped)


def test_unknown_toml_name_falls_back_to_requirements(tmp_path: Path):
    odd = tmp_path / "constraints.toml"
    odd.write_text("requests==2.25.0\n", encoding="utf-8")
    loaded = load_dependencies(odd, fake({}))
    assert loaded.kind == "requirements"
    assert [(p.name, p.version) for p in loaded.packages] == [("requests", "2.25.0")]


def test_malformed_lockfiles_raise_source_errors(tmp_path: Path):
    bad_toml = tmp_path / "poetry.lock"
    bad_toml.write_text("[[package]\nname =", encoding="utf-8")
    with pytest.raises(SourceError, match="cannot read TOML"):
        load_dependencies(bad_toml)

    bad_json = tmp_path / "Pipfile.lock"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(SourceError, match="cannot read JSON"):
        load_dependencies(bad_json)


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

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


def test_load_dependencies_text_for_npm_go_and_requirements():
    from vulnscout.sources import load_dependencies_text

    lock_text = (FIXTURES / "package-lock.v3.json").read_text(encoding="utf-8")
    npm = load_dependencies_text(lock_text, "package-lock.json")
    assert npm.kind == "package-lock.json"
    assert any(p.name == "lodash" and p.ecosystem == "npm" for p in npm.packages)
    assert npm.skipped

    go_text = (FIXTURES / "go.sum").read_text(encoding="utf-8")
    go = load_dependencies_text(go_text, "go.sum")
    assert go.kind == "go.sum"
    assert any(p.name == "golang.org/x/text" for p in go.packages)

    requirements = load_dependencies_text("requests==2.25.0\n")
    assert requirements.kind == "requirements"
    assert requirements.packages[0].ecosystem == "PyPI"

    fallback = load_dependencies_text("attrs==24.1.0\n", "constraints.toml")
    assert fallback.kind == "requirements"
    assert fallback.packages[0].name == "attrs"

    junk = load_dependencies_text("not a go line\n", "go.sum")
    assert junk.packages == []
    assert junk.skipped


def test_load_dependencies_text_requirements_reports_skipped_notes():
    from vulnscout.sources import load_dependencies_text

    loaded = load_dependencies_text(
        "--extra-index-url https://example/simple\n"
        "requests==2.25.0 --hash=sha256:abc\n"
        "-e .\n",
        "requirements.txt",
    )
    assert [(p.name, p.version) for p in loaded.packages] == [("requests", "2.25.0")]
    assert any("-e ." in item for item in loaded.skipped)


def test_requirements_ranges_resolve_from_environment_like_pyproject(tmp_path: Path):
    from vulnscout.sources import load_dependencies_text

    resolver = fake({"django": "4.2", "requests": "2.25.0"})
    path = tmp_path / "requirements.txt"
    path.write_text(
        "django>=3.2\nrequests~=2.25.0\ndjango==3.2\n", encoding="utf-8"
    )
    loaded = load_dependencies(path, resolver=resolver)
    by_name = {}
    for package in loaded.packages:
        by_name.setdefault(package.name, []).append(
            (package.version, package.resolved_from)
        )
    assert by_name["django"] == [("4.2", INSTALLED_ENV), ("3.2", None)]
    assert by_name["requests"] == [("2.25.0", INSTALLED_ENV)]

    from_text = load_dependencies_text("django>=3.2\n", resolver=resolver)
    assert (from_text.packages[0].version, from_text.packages[0].resolved_from) == (
        "4.2",
        INSTALLED_ENV,
    )
    exact_text = load_dependencies_text("django==3.2\n", resolver=fake({}))
    assert exact_text.packages[0].version == "3.2"
    assert exact_text.packages[0].resolved_from is None
    with pytest.raises(SourceError, match="not pinned"):
        load_dependencies_text("django>=3.2\n", resolver=fake({}))


def test_go_sum_ignores_go_mod_only_versions():
    from vulnscout.sources import load_dependencies_text

    text = (
        "golang.org/x/text v0.3.0/go.mod h1:aaa\n"
        "golang.org/x/text v0.14.0 h1:bbb\n"
        "github.com/only-go-mod v1.1.0/go.mod h1:ccc\n"
    )
    loaded = load_dependencies_text(text, "go.sum")
    assert [(p.name, p.version) for p in loaded.packages] == [
        ("golang.org/x/text", "v0.14.0")
    ]


def test_load_dependencies_text_rejects_bad_npm_json():
    from vulnscout.sources import SourceError, load_dependencies_text

    with pytest.raises(SourceError, match="cannot read JSON"):
        load_dependencies_text("{bad", "package-lock.json")


def test_composer_malformed_sections_are_refused(tmp_path: Path):
    from vulnscout.sources import SourceError, load_dependencies_text

    with pytest.raises(SourceError, match="must be a list"):
        load_dependencies_text('{"packages": "nope"}', "composer.lock")
    with pytest.raises(SourceError, match="no packages"):
        load_dependencies_text('{"aliases": []}', "composer.lock")


def test_composer_accepts_short_and_four_part_versions(tmp_path: Path):
    from vulnscout.sources import load_dependencies_text
    import json as jsonlib

    text = jsonlib.dumps(
        {
            "packages": [
                {"name": "typo3/cms-core", "version": "10.0.0"},
                {"name": "prestashop/prestashop", "version": "1.7.8.8"},
                {"name": "vendor/dev", "version": "dev-main"},
            ]
        }
    )
    loaded = load_dependencies_text(text, "composer.lock")
    versions = {(p.name, p.version) for p in loaded.packages}
    assert ("typo3/cms-core", "10.0.0") in versions
    assert ("prestashop/prestashop", "1.7.8.8") in versions
    assert any("vendor/dev" in item for item in loaded.skipped)


def test_composer_lock_parsing():
    loaded = load_dependencies(FIXTURES / "composer.lock")
    assert loaded.kind == "composer.lock"
    packages = {(p.name, p.version, p.ecosystem) for p in loaded.packages}
    assert ("guzzlehttp/guzzle", "7.4.0", "Packagist") in packages
    assert ("monolog/monolog", "2.9.1", "Packagist") in packages
    assert ("symfony/console", "v6.4.0", "Packagist") in packages
    assert ("phpunit/phpunit", "9.6.0", "Packagist") in packages
    assert any("vendor/dev-main" in item for item in loaded.skipped)


def test_load_dependencies_text_for_composer():
    from vulnscout.sources import load_dependencies_text

    text = (FIXTURES / "composer.lock").read_text(encoding="utf-8")
    loaded = load_dependencies_text(text, "composer.lock")
    assert loaded.kind == "composer.lock"
    assert any(p.name == "guzzlehttp/guzzle" for p in loaded.packages)


def test_cargo_lock_parsing():
    loaded = load_dependencies(FIXTURES / "Cargo.lock")
    assert loaded.kind == "Cargo.lock"
    packages = {(p.name, p.version, p.ecosystem) for p in loaded.packages}
    assert ("time", "0.1.44", "crates.io") in packages
    assert ("regex", "1.5.4", "crates.io") in packages
    assert ("serde", "1.0.0+001", "crates.io") in packages
    assert any("demo-app" in item for item in loaded.skipped)
    assert any("local-crate" in item for item in loaded.skipped)
    assert any("private-crate" in item for item in loaded.skipped)


def test_gemfile_lock_parsing():
    loaded = load_dependencies(FIXTURES / "Gemfile.lock")
    assert loaded.kind == "Gemfile.lock"
    packages = {(p.name, p.version, p.ecosystem) for p in loaded.packages}
    assert ("rack", "2.2.3", "RubyGems") in packages
    assert ("rake", "13.0.6", "RubyGems") in packages
    assert ("concurrent-ruby", "1.2.3", "RubyGems") in packages
    assert ("nokogiri", "1.16.0", "RubyGems") in packages
    assert ("CFPropertyList", "3.0.6", "RubyGems") in packages
    assert ("rack", "2.2", "RubyGems") not in packages
    assert any("rack-git" in item for item in loaded.skipped)


def test_load_dependencies_text_for_cargo_and_gemfile():
    from vulnscout.sources import load_dependencies_text

    cargo = (FIXTURES / "Cargo.lock").read_text(encoding="utf-8")
    assert load_dependencies_text(cargo, "Cargo.lock").kind == "Cargo.lock"
    gems = (FIXTURES / "Gemfile.lock").read_text(encoding="utf-8")
    assert load_dependencies_text(gems, "Gemfile.lock").kind == "Gemfile.lock"


def test_yarn_lock_v1_and_berry():
    v1 = load_dependencies(FIXTURES / "yarn.v1.lock")
    assert v1.kind == "yarn.lock"
    v1_packages = {(p.name, p.version, p.ecosystem) for p in v1.packages}
    assert ("lodash", "4.17.20", "npm") in v1_packages
    assert ("@babel/core", "7.24.0", "npm") in v1_packages
    assert ("left-pad", "1.3.0", "npm") in v1_packages
    assert any("local-pkg" in item for item in v1.skipped)

    berry = load_dependencies(FIXTURES / "yarn.berry.lock")
    berry_packages = {(p.name, p.version) for p in berry.packages}
    assert ("lodash", "4.17.20") in berry_packages
    assert ("@babel/core", "7.24.0") in berry_packages
    assert any("workspace" in item for item in berry.skipped)


def test_pnpm_lock_parsing():
    loaded = load_dependencies(FIXTURES / "pnpm-lock.yaml")
    assert loaded.kind == "pnpm-lock.yaml"
    packages = {(p.name, p.version, p.ecosystem) for p in loaded.packages}
    assert ("lodash", "4.17.20", "npm") in packages
    assert ("@babel/core", "7.24.0", "npm") in packages
    assert ("@babel/core", "7.24.1", "npm") in packages
    assert ("left-pad", "1.3.0", "npm") in packages
    assert ("acorn-jsx", "5.3.2", "npm") in packages
    assert any("local-pkg" in item for item in loaded.skipped)


def test_load_dependencies_text_for_yarn_and_pnpm():
    from vulnscout.sources import load_dependencies_text

    text = (FIXTURES / "yarn.v1.lock").read_text(encoding="utf-8")
    assert load_dependencies_text(text, "yarn.lock").kind == "yarn.lock"
    pnpm_text = (FIXTURES / "pnpm-lock.yaml").read_text(encoding="utf-8")
    assert load_dependencies_text(pnpm_text, "pnpm-lock.yaml").kind == "pnpm-lock.yaml"


def test_load_package_lock_v3_and_v1():
    v3 = load_dependencies(FIXTURES / "package-lock.v3.json")
    assert v3.kind == "package-lock.json"
    triples = [(p.name, p.version, p.ecosystem) for p in v3.packages]
    assert ("lodash", "4.17.20", "npm") in triples
    assert ("left-pad", "1.3.0", "npm") in triples
    assert ("@types/node", "20.11.0", "npm") in triples
    assert ("@babel/core", "7.24.0", "npm") in triples
    assert all(p.ecosystem == "npm" for p in v3.packages)
    assert any("demo-workspace" in item for item in v3.skipped)

    v1 = load_dependencies(FIXTURES / "package-lock.v1.json")
    assert v1.kind == "package-lock.json"
    nested = [(p.name, p.version, p.ecosystem) for p in v1.packages]
    assert ("lodash", "4.17.20", "npm") in nested
    assert ("left-pad", "1.3.0", "npm") in nested
    assert ("graceful-fs", "4.2.4", "npm") in nested
    assert ("minimist", "1.2.5", "npm") in nested


def test_load_go_sum():
    loaded = load_dependencies(FIXTURES / "go.sum")
    assert loaded.kind == "go.sum"
    triples = [(p.name, p.version, p.ecosystem) for p in loaded.packages]
    assert ("github.com/BurntSushi/toml", "v1.3.2", "Go") in triples
    assert ("golang.org/x/text", "v0.3.6", "Go") in triples
    assert ("golang.org/x/crypto", "v0.0.0-20231012003039-104605ab7028", "Go") in triples
    assert ("github.com/only-go-mod", "v1.1.0", "Go") not in triples
    assert len(loaded.skipped) == 1
    assert "example.com/bad" in loaded.skipped[0]


def test_dedupe_keeps_same_name_in_different_ecosystems():
    from vulnscout.models import Package as Pkg
    from vulnscout.sources import _dedupe

    packages = [
        Pkg("lodash", "4.17.20", "lodash==4.17.20"),
        Pkg("lodash", "4.17.20", "lodash@4.17.20", ecosystem="npm"),
    ]
    assert len(_dedupe(packages)) == 2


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
    # Bare names and ranges resolve from the installed environment.
    assert by_name["requests"].version == "2.25.0"
    assert by_name["requests"].resolved_from == INSTALLED_ENV
    assert by_name["urllib3"].version == "1.26.4"
    assert by_name["urllib3"].resolved_from == INSTALLED_ENV


def test_requirements_range_uses_installed_version_above_lower_bound():
    from vulnscout.sources import load_dependencies_text

    loaded = load_dependencies_text("urllib3>=1.26\n", resolver=fake({"urllib3": "2.2.0"}))
    assert [(p.name, p.version, p.resolved_from) for p in loaded.packages] == [
        ("urllib3", "2.2.0", INSTALLED_ENV)
    ]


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


def test_resolved_version_must_satisfy_the_declared_range(tmp_path: Path):
    project = tmp_path / "pyproject.toml"
    project.write_text(
        '[project]\nname = "x"\ndependencies = ["flask>=3.0"]\n', encoding="utf-8"
    )
    with pytest.raises(SourceError, match="does not satisfy"):
        load_dependencies(project, fake({"flask": "1.0.0"}))


def test_yarn_alias_resolves_to_the_real_package():
    from vulnscout.sources import _npm_name_from_selector

    assert _npm_name_from_selector("myalias@npm:lodash@^4.17.20") == "lodash"
    assert _npm_name_from_selector("myalias@npm:@scope/pkg@^1.2.3") == "@scope/pkg"
    assert _npm_name_from_selector("lodash@^4.17.20") == "lodash"


def test_text_upload_parses_poetry_uv_and_pipfile(tmp_path: Path):
    from vulnscout.sources import load_dependencies_text

    for name in ("poetry.lock", "uv.lock", "Pipfile.lock"):
        text = (FIXTURES / name).read_text(encoding="utf-8")
        loaded = load_dependencies_text(text, name)
        assert loaded.kind == name.lower()
        assert loaded.packages


def test_text_upload_errors_hide_temp_paths():
    from vulnscout.sources import load_dependencies_text

    cases = (
        ("poetry.lock", "[[package]\nname ="),
        ("poetry.lock", '[[package]]\nname = "requests"\nversion = "not-a-version"\n'),
        ("uv.lock", "[[package]\nname ="),
        ("Pipfile.lock", "{not json"),
    )
    for name, text in cases:
        with pytest.raises(SourceError) as caught:
            load_dependencies_text(text, name)
        message = str(caught.value)
        assert name in message
        assert "/tmp/" not in message
        assert "tmp" not in message.lower()
        assert caught.value.__cause__ is not None


def test_text_upload_rejects_pyproject_with_a_clear_message():
    from vulnscout.sources import load_dependencies_text

    with pytest.raises(SourceError, match="needs an installed environment"):
        load_dependencies_text("[project]\nname = 'x'\n", "pyproject.toml")


def test_gemfile_platform_suffix_with_extra_tokens_is_stripped():
    from vulnscout.sources import _gemfile_parts

    text = (
        "PLATFORMS\n"
        "  x86_64-linux\n"
        "\n"
        "GEM\n"
        "  remote: https://rubygems.org/\n"
        "  specs:\n"
        "    nokogiri (1.19.6-x86_64-linux-gnu)\n"
    )
    packages, skipped = _gemfile_parts(text, "Gemfile.lock")
    assert [(p.name, p.version) for p in packages] == [("nokogiri", "1.19.6")]
    assert skipped == []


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

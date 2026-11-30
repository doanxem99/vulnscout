from pathlib import Path

import pytest

from vulnscout.parsing import (
    RequirementParseError,
    parse_requirements,
    parse_requirements_text,
)


def test_parse_supported_operators_extras_markers_comments(tmp_path: Path):
    (tmp_path / "base.txt").write_text("urllib3~=1.26.4 # transitive\n", encoding="utf-8")
    main = tmp_path / "requirements.txt"
    main.write_text(
        "# header\n"
        "requests[security]==2.25.0 ; python_version >= '3.8'\n"
        "PyYAML>=5.3.1\n"
        "-r base.txt\n"
        "python-dotenv==1.0.1\n",
        encoding="utf-8",
    )
    pkgs = parse_requirements(main)
    assert [(p.name, p.version, p.extras) for p in pkgs] == [
        ("requests", "2.25.0", ("security",)),
        ("pyyaml", "5.3.1", ()),
        ("urllib3", "1.26.4", ()),
        ("python-dotenv", "1.0.1", ()),
    ]
    assert pkgs[0].markers == 'python_version >= "3.8"'


@pytest.mark.parametrize(
    "bad_line",
    ["flask", "django<4.0", "boto3!=1.0", "https://example.com/a.whl", "pkg==1.0,>=2.0"],
)
def test_parse_fails_loudly_on_unsupported_specs(bad_line: str):
    with pytest.raises(RequirementParseError):
        parse_requirements_text(bad_line)


def test_parse_allows_unpinned_only_when_asked():
    packages = parse_requirements_text("flask", allow_unpinned=True)
    assert [(p.name, p.version) for p in packages] == [("flask", "")]
    with pytest.raises(RequirementParseError, match="no version"):
        parse_requirements_text("flask")
    with pytest.raises(RequirementParseError):
        parse_requirements_text("flask<4", allow_unpinned=True)


def test_parse_detects_circular_includes(tmp_path: Path):
    (tmp_path / "a.txt").write_text("-r b.txt\n", encoding="utf-8")
    (tmp_path / "b.txt").write_text("-r a.txt\n", encoding="utf-8")
    with pytest.raises(RequirementParseError, match="Circular"):
        parse_requirements(tmp_path / "a.txt")


def test_parse_reports_missing_include(tmp_path: Path):
    (tmp_path / "main.txt").write_text("-r nope.txt\n", encoding="utf-8")
    with pytest.raises(RequirementParseError, match="not found"):
        parse_requirements(tmp_path / "main.txt")


def test_parse_rejects_includes_when_not_allowed(tmp_path: Path):
    (tmp_path / "base.txt").write_text("requests==2.25.0\n", encoding="utf-8")
    with pytest.raises(RequirementParseError, match="not allowed"):
        parse_requirements_text("-r base.txt", tmp_path, allow_includes=False)


def test_parse_fixture_file():
    from pathlib import Path as P

    path = P(__file__).parent / "fixtures" / "sample_requirements.txt"
    names = [p.name for p in parse_requirements(path)]
    assert names == ["requests", "pyyaml", "jinja2", "urllib3", "pyspark"]

from datetime import date
from pathlib import Path

import pytest

from vulnscout.ignores import (
    IgnoreError,
    IgnoreRule,
    apply_ignores,
    load_ignore_file,
    parse_ignore_text,
)
from vulnscout.models import Advisory, Finding, Package


def _finding(advisory_id: str = "GHSA-1", package: str = "requests") -> Finding:
    return Finding(
        package=Package(package, "1.0.0", f"{package}==1.0.0"),
        advisory=Advisory(advisory_id, package, "summary"),
    )


def test_parse_ignore_text_accepts_full_and_minimal_rules():
    rules = parse_ignore_text(
        '{"ignores": ['
        '{"advisory": "GHSA-1", "reason": "accepted", "package": "requests", '
        '"expires": "2027-01-31"},'
        '{"advisory": "GHSA-2", "reason": "accepted"}'
        "]}"
    )
    assert rules == [
        IgnoreRule("GHSA-1", "accepted", "requests", date(2027, 1, 31)),
        IgnoreRule("GHSA-2", "accepted"),
    ]


def test_parse_ignore_text_allows_empty_file():
    assert parse_ignore_text(" \n") == []


@pytest.mark.parametrize(
    "content",
    [
        "{bad",
        "[]",
        '{"ignores": [{"advisory": "GHSA-1"}]}',
        '{"ignores": [{"advisory": "GHSA-1", "reason": ""}]}',
        '{"ignores": [{"advisory": "", "reason": "x"}]}',
        '{"ignores": [{"advisory": "GHSA-1", "reason": "x", "expires": "2027-13-01"}]}',
        '{"ignores": [{"advisory": "GHSA-1", "reason": "x", "extra": 1}]}',
    ],
)
def test_parse_ignore_text_rejects_invalid_rules(content: str):
    with pytest.raises(IgnoreError):
        parse_ignore_text(content, "test-ignore")


def test_load_ignore_file_missing_and_invalid(tmp_path: Path):
    with pytest.raises(IgnoreError, match="not found"):
        load_ignore_file(tmp_path / "missing")

    bad = tmp_path / ".vulnscout-ignore"
    bad.write_text("{bad", encoding="utf-8")
    with pytest.raises(IgnoreError, match="invalid JSON"):
        load_ignore_file(bad)


def test_apply_ignores_matches_package_scope_and_active_expiry():
    rules = [
        IgnoreRule(
            "GHSA-1",
            "scoped",
            package="requests",
            expires=date(2026, 12, 31),
        ),
        IgnoreRule("GHSA-2", "expired", expires=date(2026, 12, 20)),
        IgnoreRule("GHSA-3", "other package", package="flask"),
    ]
    findings = [
        _finding("GHSA-1", "requests"),
        _finding("GHSA-1", "django"),
        _finding("GHSA-2", "requests"),
        _finding("GHSA-3", "requests"),
    ]

    active, ignored = apply_ignores(findings, rules, today=date(2026, 12, 21))

    assert [finding.advisory.id for finding in active] == [
        "GHSA-1",
        "GHSA-2",
        "GHSA-3",
    ]
    assert [(item.finding.package.name, item.rule.reason) for item in ignored] == [
        ("requests", "scoped")
    ]


def test_apply_ignores_expires_after_the_expiry_date():
    rule = IgnoreRule("GHSA-1", "until date", expires=date(2026, 12, 21))

    active, ignored = apply_ignores([_finding()], [rule], today=date(2026, 12, 21))
    assert active == []
    assert len(ignored) == 1

    active, ignored = apply_ignores([_finding()], [rule], today=date(2026, 12, 22))
    assert len(active) == 1
    assert ignored == []

from pathlib import Path

import pytest

from vulnscout.baseline import (
    BaselineError,
    finding_key,
    load_baseline_file,
    parse_baseline_text,
    partition_findings,
)
from vulnscout.models import Advisory, Finding, Package


def _finding(
    package: str = "requests",
    version: str = "2.25.0",
    advisory_id: str = "GHSA-1",
    ecosystem: str = "PyPI",
) -> Finding:
    return Finding(
        package=Package(package, version, f"{package}=={version}", ecosystem=ecosystem),
        advisory=Advisory(advisory_id, package, "summary", package_ecosystem=ecosystem),
    )


def test_parse_baseline_text_reads_finding_keys():
    keys = parse_baseline_text(
        '{"findings": ['
        '{"package": "requests", "version": "2.25.0", "ecosystem": "PyPI", '
        '"advisory": {"id": "GHSA-1"}},'
        '{"package": "lodash", "version": "4.17.20", "ecosystem": "npm", '
        '"advisory": {"id": "GHSA-2"}}'
        "]}"
    )
    assert keys == {
        ("PyPI", "requests", "2.25.0", "GHSA-1"),
        ("npm", "lodash", "4.17.20", "GHSA-2"),
    }


@pytest.mark.parametrize(
    "content",
    [
        "{bad",
        "[]",
        "{}",
        '{"findings": "nope"}',
        '{"findings": [{"package": "requests"}]}',
        '{"findings": [{"package": "requests", "version": "1", "ecosystem": "PyPI"}]}',
    ],
)
def test_parse_baseline_text_rejects_invalid_reports(content: str):
    with pytest.raises(BaselineError):
        parse_baseline_text(content, "baseline.json")


def test_load_baseline_file_missing_and_invalid(tmp_path: Path):
    with pytest.raises(BaselineError, match="not found"):
        load_baseline_file(tmp_path / "missing.json")

    bad = tmp_path / "baseline.json"
    bad.write_text("{bad", encoding="utf-8")
    with pytest.raises(BaselineError, match="invalid JSON"):
        load_baseline_file(bad)


def test_finding_key_and_partition_keep_order():
    existing = _finding("requests", "2.25.0", "GHSA-1")
    new = _finding("pyspark", "2.4.0", "GHSA-2")
    other_version = _finding("requests", "2.26.0", "GHSA-1")
    baseline = {finding_key(existing)}

    new_findings, existing_findings = partition_findings(
        [existing, new, other_version], baseline
    )

    assert new_findings == [new, other_version]
    assert existing_findings == [existing]

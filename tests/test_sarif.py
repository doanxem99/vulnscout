from vulnscout.models import Advisory, AffectedRange, Finding, Package
from vulnscout.pipeline import ScanResult
from vulnscout.sarif import sarif_json


def _finding(
    package: str,
    version: str,
    advisory_id: str,
    *,
    cvss: float | None,
    fixed: str | None,
    in_kev: bool = False,
    resolved_from: str | None = None,
) -> Finding:
    pkg = Package(package, version, f"{package}=={version}", resolved_from=resolved_from)
    advisory = Advisory(
        advisory_id,
        package,
        f"{package} issue",
        "details",
        (),
        cvss,
        (AffectedRange("0", fixed),) if fixed else (),
        fixed,
    )
    return Finding(package=pkg, advisory=advisory, in_kev=in_kev)


def test_sarif_json_builds_rules_results_and_properties():
    findings = [
        _finding(
            "requests",
            "2.25.0",
            "GHSA-1",
            cvss=9.8,
            fixed="2.31.0",
            resolved_from="installed environment",
        ),
        _finding("pyspark", "2.4.0", "GHSA-2", cvss=5.4, fixed=None, in_kev=True),
        _finding("legacy", "1.0.0", "GHSA-3", cvss=None, fixed=None),
    ]
    result = ScanResult([f.package for f in findings], findings, [], [])

    document = sarif_json(result, "0.9.7", "requirements.txt")

    assert document["version"] == "2.1.0"
    run = document["runs"][0]
    assert run["tool"]["driver"]["name"] == "VulnScout"
    assert run["tool"]["driver"]["version"] == "0.9.7"
    rules = run["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == ["GHSA-1", "GHSA-2", "GHSA-3"]

    results = run["results"]
    assert [item["ruleId"] for item in results] == ["GHSA-1", "GHSA-2", "GHSA-3"]
    assert [item["level"] for item in results] == ["error", "warning", "note"]
    first = results[0]
    assert first["ruleIndex"] == 0
    assert "requests 2.25.0" in first["message"]["text"]
    assert "requests issue" in first["message"]["text"]
    assert (
        first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        == "requirements.txt"
    )
    assert first["properties"]["package"] == "requests"
    assert first["properties"]["version"] == "2.25.0"
    assert first["properties"]["severity"] == "critical"
    assert first["properties"]["in_kev"] is False
    assert first["properties"]["fixed_version"] == "2.31.0"
    assert first["properties"]["resolved_from"] == "installed environment"
    assert results[1]["properties"]["in_kev"] is True


def test_sarif_json_dedupes_rules_for_shared_advisory():
    first = _finding("requests", "2.25.0", "GHSA-1", cvss=7.5, fixed="2.31.0")
    second = _finding("urllib3", "1.0.0", "GHSA-1", cvss=7.5, fixed="2.31.0")
    result = ScanResult([first.package, second.package], [first, second], [], [])

    document = sarif_json(result, "0.9.7")

    run = document["runs"][0]
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert [item["ruleIndex"] for item in run["results"]] == [0, 0]


def test_sarif_json_uses_installed_environment_without_source_path():
    finding = _finding("requests", "2.25.0", "GHSA-1", cvss=7.5, fixed="2.31.0")
    document = sarif_json(ScanResult([finding.package], [finding], [], []), "0.9.7")
    uri = document["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert uri == "installed%20environment"

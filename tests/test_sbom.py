import json

from vulnscout.models import Advisory, AffectedRange, Finding, Package
from vulnscout.pipeline import ScanResult
from vulnscout.sbom import cyclonedx_json, spdx_text


def _result() -> ScanResult:
    requests = Package("requests", "2.25.0", "requests==2.25.0")
    anyio = Package(
        "anyio", "4.16.0", "anyio==4.16.0", resolved_from="installed environment"
    )
    critical = Advisory(
        "GHSA-j8r2-6x86-q33q",
        "requests",
        "Proxy-Authorization header leak",
        "details",
        ("CVE-2023-32681",),
        6.1,
        (AffectedRange("0", "2.31.0"),),
        "2.31.0",
    )
    kev = Advisory(
        "GHSA-4x9r-j582-cgr8",
        "pyspark",
        "Apache Spark UI impersonation",
        "details",
        ("CVE-2022-33891",),
        8.8,
        (AffectedRange("0", "3.1.3"),),
        "3.1.3",
    )
    pyspark = Package("pyspark", "2.4.0", "pyspark==2.4.0")
    findings = [
        Finding(package=pyspark, advisory=kev, in_kev=True, rank=1),
        Finding(package=requests, advisory=critical, in_kev=False, rank=2),
    ]
    return ScanResult(
        packages=[requests, anyio, pyspark],
        findings=findings,
        explanations=[],
        no_match=["anyio"],
    )


def test_cyclonedx_document_shape():
    document = cyclonedx_json(_result(), "0.3.0")
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.5"
    assert document["metadata"]["tools"]["components"][0]["version"] == "0.3.0"
    components = {component["name"]: component for component in document["components"]}
    assert set(components) == {"requests", "anyio", "pyspark"}
    assert components["requests"]["purl"] == "pkg:pypi/requests@2.25.0"
    assert components["anyio"]["bom-ref"] == "pkg:pypi/anyio@4.16.0"


def test_cyclonedx_vulnerabilities_link_to_components():
    document = cyclonedx_json(_result(), "0.3.0")
    vulns = {entry["id"]: entry for entry in document["vulnerabilities"]}
    proxy = vulns["GHSA-j8r2-6x86-q33q"]
    assert proxy["affects"] == [{"ref": "pkg:pypi/requests@2.25.0"}]
    assert proxy["ratings"][0]["severity"] == "medium"
    assert proxy["ratings"][0]["score"] == 6.1
    assert proxy["recommendation"] == "Upgrade to 2.31.0 or later."

    spark = vulns["GHSA-4x9r-j582-cgr8"]
    assert {"name": "vulnscout:known_exploited", "value": "true"} in spark["properties"]
    assert spark["ratings"][0]["severity"] == "high"
    assert "vulnscout:resolved_from" not in json.dumps(spark)


def test_cyclonedx_component_carries_resolved_from_property():
    document = cyclonedx_json(_result(), "0.3.0")
    components = {component["name"]: component for component in document["components"]}
    assert components["anyio"]["properties"] == [
        {"name": "vulnscout:resolved_from", "value": "installed environment"}
    ]
    assert "properties" not in components["requests"]
    assert "properties" not in components["pyspark"]


def test_cyclonedx_without_findings_is_still_valid():
    document = cyclonedx_json(
        ScanResult([Package("anyio", "4.16.0", "anyio==4.16.0")], [], [], ["anyio"]),
        "0.3.0",
    )
    assert document["components"]
    assert document["vulnerabilities"] == []


def test_sbom_purls_for_npm_and_go():
    packages = [
        Package("@babel/core", "7.24.0", "@babel/core@7.24.0", ecosystem="npm"),
        Package("golang.org/x/text", "v0.3.7", "golang.org/x/text v0.3.7", ecosystem="Go"),
        Package("lodash", "4.17.20", "lodash@4.17.20", ecosystem="npm"),
    ]
    result = ScanResult(packages=packages, findings=[], explanations=[], no_match=[])
    cdx = cyclonedx_json(result, "0.4.0")
    purls = [component["purl"] for component in cdx["components"]]
    assert "pkg:npm/%40babel/core@7.24.0" in purls
    assert "pkg:npm/lodash@4.17.20" in purls
    assert "pkg:golang/golang.org/x/text@v0.3.7" in purls
    spdx = spdx_text(result, "0.4.0")
    assert "ExternalRef: PACKAGE-MANAGER purl pkg:npm/%40babel/core@7.24.0" in spdx
    assert "ExternalRef: PACKAGE-MANAGER purl pkg:golang/golang.org/x/text@v0.3.7" in spdx


def test_spdx_declares_mandatory_license_fields():

    text = spdx_text(_result(), "0.7.0")
    assert text.count("PackageLicenseConcluded: NOASSERTION") == text.count("PackageName:")
    assert text.count("PackageLicenseDeclared: NOASSERTION") == text.count("PackageName:")
    assert text.count("PackageCopyrightText: NOASSERTION") == text.count("PackageName:")


def test_sbom_purl_for_composer():
    package = Package(
        "guzzlehttp/guzzle", "7.4.0", "guzzlehttp/guzzle 7.4.0", ecosystem="Packagist"
    )
    result = ScanResult([package], [], [], [])
    document = cyclonedx_json(result, "0.7.0")
    assert document["components"][0]["purl"] == (
        "pkg:composer/guzzlehttp/guzzle@7.4.0"
    )
    assert "pkg:composer/guzzlehttp/guzzle@7.4.0" in spdx_text(result, "0.7.0")


def test_sbom_purls_for_cargo_and_rubygems():
    packages = [
        Package("time", "0.1.44", "time@0.1.44", ecosystem="crates.io"),
        Package("rack", "2.2.3", "rack (2.2.3)", ecosystem="RubyGems"),
    ]
    result = ScanResult(packages=packages, findings=[], explanations=[], no_match=[])
    document = cyclonedx_json(result, "0.6.0")
    purls = {component["purl"] for component in document["components"]}
    assert "pkg:cargo/time@0.1.44" in purls
    assert "pkg:gem/rack@2.2.3" in purls
    spdx = spdx_text(result, "0.6.0")
    assert "pkg:cargo/time@0.1.44" in spdx
    assert "pkg:gem/rack@2.2.3" in spdx


def test_purl_encodes_plus_and_lowercases_go_paths():
    package = Package(
        "github.com/BurntSushi/toml",
        "v2.4.0+incompatible",
        "x",
        ecosystem="Go",
    )
    document = cyclonedx_json(ScanResult([package], [], [], []), "0.4.0")
    assert (
        document["components"][0]["purl"]
        == "pkg:golang/github.com/burntsushi/toml@v2.4.0%2Bincompatible"
    )


def test_purl_encodes_versions_that_contain_reserved_characters():
    package = Package("weird.pkg", "1.0+local", "weird.pkg==1.0+local")
    document = cyclonedx_json(ScanResult([package], [], [], []), "0.3.0")
    assert document["components"][0]["purl"] == "pkg:pypi/weird.pkg@1.0%2Blocal"
    assert document["components"][0]["bom-ref"] == "pkg:pypi/weird.pkg@1.0%2Blocal"


def test_spdx_ids_stay_unique_when_slugs_collide():
    packages = [
        Package("pkg", "1!0", "pkg==1!0"),
        Package("pkg", "1-0", "pkg==1-0"),
    ]
    text = spdx_text(ScanResult(packages, [], [], []), "0.3.0")
    ids = [line.split(": ", 1)[1] for line in text.splitlines() if line.startswith("SPDXID: SPDXRef-Package")]
    assert len(ids) == 2
    assert len(set(ids)) == 2


def test_spdx_document_headers_and_packages():
    text = spdx_text(_result(), "0.3.0")
    assert "SPDXVersion: SPDX-2.3" in text
    assert "DataLicense: CC0-1.0" in text
    assert "SPDXID: SPDXRef-DOCUMENT" in text
    assert "Creator: Tool: vulnscout-0.3.0" in text
    assert "DocumentNamespace: https://vulnscout.local/spdx/" in text
    assert text.count("PackageName: ") == 3
    assert "PackageName: anyio" in text
    assert "ExternalRef: PACKAGE-MANAGER purl pkg:pypi/anyio@4.16.0" in text


def test_spdx_records_vulnerabilities_per_package():
    text = spdx_text(_result(), "0.3.0")
    lines = [line for line in text.splitlines() if line.startswith("PackageComment:")]
    assert len(lines) == 3
    joined = "\n".join(lines)
    assert "GHSA-j8r2-6x86-q33q (medium)" in joined
    assert "GHSA-4x9r-j582-cgr8 (high, KEV)" in joined
    assert "Version source: installed environment" in joined
    assert text.count("Relationship: SPDXRef-DOCUMENT DESCRIBES") == 3


def test_spdx_package_comment_includes_resolved_from():
    text = spdx_text(_result(), "0.3.0")
    sections = text.split("\n\n")
    anyio_section = next(section for section in sections if "PackageName: anyio" in section)
    assert "PackageComment: Version source: installed environment" in anyio_section
    requests_section = next(section for section in sections if "PackageName: requests" in section)
    assert "Version source:" not in requests_section


def test_spdx_combines_vulnerability_and_resolved_from_comment():
    package = Package("requests", "2.25.0", "requests>=2", resolved_from="installed environment")
    advisory = Advisory(
        "GHSA-test",
        "requests",
        "summary",
        "details",
        (),
        8.0,
        (AffectedRange("0", "2.31.0"),),
        "2.31.0",
    )
    result = ScanResult(
        packages=[package],
        findings=[Finding(package=package, advisory=advisory)],
        explanations=[],
        no_match=[],
    )
    comments = [
        line
        for line in spdx_text(result, "0.9.7").splitlines()
        if line.startswith("PackageComment:")
    ]
    assert comments == [
        "PackageComment: Known vulnerabilities: GHSA-test (high); "
        "Version source: installed environment"
    ]

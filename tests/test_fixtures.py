import json
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"


def test_osv_and_kev_fixtures_valid_schema():
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    kev = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
    reqs = (FIXTURES / "sample_requirements.txt").read_text(encoding="utf-8")

    assert len(osv["results"]) == 5
    ids = {v["id"] for r in osv["results"] for v in r.get("vulns", [])}
    assert "GHSA-8q59-q68h-6hv4" in ids
    assert "GHSA-4x9r-j582-cgr8" in ids
    assert any(item["cveID"] == "CVE-2022-33891" for item in kev["vulnerabilities"])
    assert "requests==2.25.0" in reqs
    for vuln in (v for r in osv["results"] for v in r.get("vulns", [])):
        assert vuln["id"] and (vuln["summary"] or vuln["details"])
        assert vuln["affected"], "fixtures must keep PyPI affected data"


def test_every_fixture_cve_is_real_kev_when_present():
    kev = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
    for item in kev["vulnerabilities"]:
        assert item["cveID"].startswith("CVE-")
        assert "dateAdded" in item and "vulnerabilityName" in item

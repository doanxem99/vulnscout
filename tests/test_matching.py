import json
from pathlib import Path

from vulnscout.matching import is_version_affected, match_packages
from vulnscout.models import AffectedRange, Package
from vulnscout.osv_store import OSVStore

FIXTURES = Path(__file__).parent / "fixtures"


def test_affected_range_semantics_introduced_fixed_last_affected():
    fixed_range = (AffectedRange(introduced="2.3.0", fixed="2.31.0", last_affected=None),)
    assert is_version_affected("2.25.0", fixed_range) is True
    assert is_version_affected("2.31.0", fixed_range) is False
    assert is_version_affected("2.2.9", fixed_range) is False
    assert is_version_affected("2.31.0rc1", fixed_range) is True
    assert is_version_affected("2.30.99", fixed_range) is True

    last = (AffectedRange(introduced="1.0.0", fixed=None, last_affected="1.5.0"),)
    assert is_version_affected("1.5.0", last) is True
    assert is_version_affected("1.5.1", last) is False

    open_range = (AffectedRange(introduced="0"),)
    assert is_version_affected("0.0.1", open_range) is True


def test_multiple_ranges_union():
    ranges = (
        AffectedRange(introduced="1.0", fixed="1.2"),
        AffectedRange(introduced="2.0", fixed="2.4"),
    )
    assert is_version_affected("1.1", ranges) is True
    assert is_version_affected("2.3", ranges) is True
    assert is_version_affected("1.5", ranges) is False


def test_match_packages_against_sqlite_store(tmp_path: Path):
    store = OSVStore(tmp_path / "db.sqlite")
    store.init_db()
    vulnerable = Package("requests", "2.25.0", "requests==2.25.0")
    patched = Package("requests", "99.0.0", "requests==99.0.0")
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    store.upsert_advisories_from_osv_batch([vulnerable], osv)

    findings = match_packages([vulnerable, patched], store)
    assert findings
    assert all(f.package.version == "2.25.0" for f in findings)
    ids = {f.advisory.id for f in findings}
    assert "GHSA-9hjg-9r4m-mvj7" in ids
    assert match_packages([patched], store) == []


def test_match_dedupes_same_cve_across_ghsa_and_pysec(tmp_path: Path):
    store = OSVStore(tmp_path / "db2.sqlite")
    store.init_db()
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    packages = [
        Package("pyyaml", "5.3.1", "pyyaml==5.3.1"),
        Package("jinja2", "2.11.2", "jinja2==2.11.2"),
        Package("urllib3", "1.26.4", "urllib3==1.26.4"),
        Package("pyspark", "2.4.0", "pyspark==2.4.0"),
    ]
    store.upsert_advisories_from_osv_batch(packages, {"results": osv["results"][1:]})
    store.upsert_kev_json(json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8")))
    findings = match_packages(packages, store)
    cve_keys = []
    for finding in findings:
        cves = sorted(a for a in finding.advisory.aliases if a.startswith("CVE-"))
        cve_keys.append(cves[0] if cves else finding.advisory.id)
    assert len(cve_keys) == len(set(cve_keys))
    assert any(f.in_kev for f in findings)

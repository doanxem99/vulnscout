import json
from pathlib import Path

from vulnscout.matching import _dedupe, fixed_version_for, is_version_affected, match_packages
from vulnscout.models import Advisory, AffectedRange, Finding, Package
from vulnscout.osv_store import OSVStore

FIXTURES = Path(__file__).parent / "fixtures"


def test_normalize_name_per_ecosystem():
    from vulnscout.models import normalize_name

    assert normalize_name("Flask_Cors", "PyPI") == "flask-cors"
    assert normalize_name("@Babel/Core", "npm") == "@babel/core"
    assert normalize_name("github.com/BurntSushi/toml", "Go") == "github.com/BurntSushi/toml"


def test_semver_matching_npm_and_go():
    from vulnscout.matching import parse_semver

    npm_range = (AffectedRange(introduced="0", fixed="4.17.21"),)
    assert is_version_affected("4.17.15", npm_range, ecosystem="npm") is True
    assert is_version_affected("4.17.21-rc.1", npm_range, ecosystem="npm") is True
    assert is_version_affected("4.17.21", npm_range, ecosystem="npm") is False
    go_range = (AffectedRange(introduced="0", fixed="0.3.8"),)
    assert is_version_affected("v0.3.7", go_range, ecosystem="Go") is True
    assert is_version_affected("v0.0.0-20200101000000-abcdef", go_range, ecosystem="Go") is True
    assert is_version_affected("v2.4.0+incompatible", go_range, ecosystem="Go") is False
    assert is_version_affected("not-a-semver", go_range, ecosystem="Go") is False
    open_range = (AffectedRange(introduced="0"),)
    assert is_version_affected("not-a-semver", open_range, ecosystem="Go") is False
    assert parse_semver("v2.4.0+incompatible", allow_v_prefix=True) == parse_semver("2.4.0")
    assert parse_semver("1.0.0-alpha..1") is None
    assert parse_semver("1.0.0-01") is None
    assert parse_semver("1.0.0+.") is None
    assert parse_semver("v1.2.3", allow_v_prefix=True) == parse_semver("1.2.3")
    assert parse_semver("1.2") is None


def test_exact_versions_with_git_only_range_match(tmp_path: Path):
    raw = {
        "id": "AUDIT-EXACT-1",
        "summary": "Exact-version advisory",
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "demo"},
                "versions": ["1.0.0"],
                "ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}],
            }
        ],
    }
    store = OSVStore(tmp_path / "exact.db")
    store.init_db()
    store.upsert_advisories_from_osv_batch(
        [Package("demo", "1.0.0", "demo==1.0.0")], {"results": [{"vulns": [raw]}]}
    )
    affected = match_packages([Package("demo", "1.0.0", "demo==1.0.0")], store)
    assert [finding.advisory.id for finding in affected] == ["AUDIT-EXACT-1"]
    assert affected[0].advisory.fixed_version is None
    assert match_packages([Package("demo", "2.0.0", "demo==2.0.0")], store) == []


def test_match_crates_and_rubygems_advisories(tmp_path: Path):
    store = OSVStore(tmp_path / "extra.db")
    store.init_db()
    data = json.loads(
        (FIXTURES / "sources" / "osv_extra.json").read_text(encoding="utf-8")
    )
    packages = [
        Package("time", "0.1.44", "time@0.1.44", ecosystem="crates.io"),
        Package("rack", "2.2.3", "rack (2.2.3)", ecosystem="RubyGems"),
    ]
    store.upsert_advisories_from_osv_batch(packages, data)
    findings = match_packages(packages, store)
    crates = [f for f in findings if f.package.ecosystem == "crates.io"]
    gems = [f for f in findings if f.package.ecosystem == "RubyGems"]
    assert crates
    assert any(
        "CVE-2020-26235" in finding.advisory.aliases or "CVE-2020-26235" == finding.advisory.id
        for finding in crates
    )
    assert gems
    gem_ids = {f.advisory.id for f in gems}
    assert "GHSA-5v64-555j-wjxm" in gem_ids
    assert all(f.package.name == "rack" for f in gems)


def test_fixed_version_for_semver_branches():
    ranges = (
        AffectedRange(introduced="1.0.0", fixed="1.2.0"),
        AffectedRange(introduced="2.0.0", fixed="2.1.0-rc.1"),
    )
    assert fixed_version_for("1.1.0", ranges, ecosystem="npm") == "1.2.0"
    assert fixed_version_for("2.0.5", ranges, ecosystem="npm") == "2.1.0-rc.1"


def test_dedupe_separates_ecosystems_for_the_same_name():
    pypi = Finding(
        Package("lodash", "1.0.0", "lodash==1.0.0"),
        Advisory("GHSA-x", "lodash", "s", "d", ("CVE-2024-0001",), 5.0, (), None),
        rank=1,
    )
    npm = Finding(
        Package("lodash", "1.0.0", "lodash@1.0.0", ecosystem="npm"),
        Advisory("GHSA-x", "lodash", "s", "d", ("CVE-2024-0001",), 5.0, (), None, package_ecosystem="npm"),
        rank=2,
    )
    unique = _dedupe([pypi, npm])
    assert {f.package.ecosystem for f in unique} == {"PyPI", "npm"}


def test_packagist_versions_allow_short_and_four_part_ranges():
    assert is_version_affected(
        "10.0.0", (AffectedRange(introduced="10.0", fixed="10.4.2"),), "Packagist"
    ) is True
    assert is_version_affected(
        "1.2.3.3", (AffectedRange(introduced="0", fixed="1.2.3.4"),), "Packagist"
    ) is True
    assert is_version_affected(
        "1.2.3.4", (AffectedRange(introduced="0", fixed="1.2.3.4"),), "Packagist"
    ) is False
    assert is_version_affected(
        "1.0.0-beta1", (AffectedRange(introduced="0", fixed="1.0.0"),), "Packagist"
    ) is True
    assert is_version_affected(
        "v1.2.3", (AffectedRange(introduced="0", fixed="1.2.4"),), "Packagist"
    ) is True


def test_match_packagist_advisories(tmp_path: Path):
    store = OSVStore(tmp_path / "composer.db")
    store.init_db()
    data = json.loads(
        (FIXTURES / "sources" / "osv_composer.json").read_text(encoding="utf-8")
    )
    package = Package(
        "guzzlehttp/guzzle", "7.4.0", "guzzlehttp/guzzle 7.4.0", ecosystem="Packagist"
    )
    store.upsert_advisories_from_osv_batch([package], data)
    findings = match_packages([package], store)
    ids = {finding.advisory.id for finding in findings}
    assert "GHSA-94pj-82f3-465w" in ids
    patched = Package(
        "guzzlehttp/guzzle", "9.0.0", "guzzlehttp/guzzle 9.0.0", ecosystem="Packagist"
    )
    assert match_packages([patched], store) == []


def test_rubygems_ordering_edges_and_semver_build_metadata():
    from vulnscout.matching import parse_semver

    assert not is_version_affected(
        "1.0", (AffectedRange(introduced="1.0.0.1", fixed="2.0"),), "RubyGems"
    )
    assert is_version_affected(
        "1.0.0.0.pre", (AffectedRange(introduced="0", fixed="1.0.0"),), "RubyGems"
    )
    assert is_version_affected(
        "1.0.0-1", (AffectedRange(introduced="0", fixed="1.0.0"),), "RubyGems"
    )
    assert not is_version_affected("1!2", (AffectedRange(introduced="0"),), "RubyGems")
    assert parse_semver("1.0.0+001") is not None
    assert parse_semver("1.0.0-01") is None


def test_crates_and_rubygems_matching():
    crates_range = (AffectedRange(introduced="0", fixed="0.2.23"),)
    assert is_version_affected("0.1.44", crates_range, ecosystem="crates.io") is True
    assert is_version_affected("0.2.23", crates_range, ecosystem="crates.io") is False
    assert is_version_affected("0.2.23-rc.1", crates_range, ecosystem="crates.io") is True

    ruby_range = (AffectedRange(introduced="0", fixed="2.2.25"),)
    assert is_version_affected("2.2.3", ruby_range, ecosystem="RubyGems") is True
    assert is_version_affected("2.2.25", ruby_range, ecosystem="RubyGems") is False
    assert is_version_affected("2.2.25.pre", ruby_range, ecosystem="RubyGems") is True
    assert is_version_affected("2.2.0.a", ruby_range, ecosystem="RubyGems") is True
    assert is_version_affected("not-a-version!", ruby_range, ecosystem="RubyGems") is False
    assert fixed_version_for("2.2.3", ruby_range, ecosystem="RubyGems") == "2.2.25"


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


def test_dedupe_keeps_two_vulnerable_copies_of_one_package(tmp_path: Path):
    store = OSVStore(tmp_path / "db4.sqlite")
    store.init_db()
    from vulnscout.models import Package as Pkg
    import json as jsonlib

    raw = {
        "id": "GHSA-multi-0001",
        "summary": "multi",
        "details": "multi",
        "aliases": ["CVE-2024-0002"],
        "affected": [
            {
                "package": {"name": "dup-pkg", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.0"}]}],
            }
        ],
    }
    with store._connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO advisories VALUES (?, ?, ?)",
            (raw["id"], jsonlib.dumps(raw), "2026-01-01"),
        )
        conn.execute(
            "INSERT OR IGNORE INTO package_index VALUES (?, ?, ?)",
            ("PyPI", "dup-pkg", raw["id"]),
        )
    findings = match_packages(
        [Pkg("dup-pkg", "1.0", "dup-pkg==1.0"), Pkg("dup-pkg", "2.0", "dup-pkg==2.0")],
        store,
    )
    assert {finding.package.version for finding in findings} == {"1.0", "2.0"}


def test_dedupe_keeps_same_cve_across_different_packages(tmp_path: Path):
    store = OSVStore(tmp_path / "db3.sqlite")
    store.init_db()
    from vulnscout.models import Advisory, AffectedRange
    from vulnscout.osv_store import advisory_from_osv

    raw = {
        "id": "GHSA-shared-0001",
        "summary": "shared",
        "details": "shared",
        "aliases": ["CVE-2024-0001"],
        "affected": [
            {"package": {"name": name, "ecosystem": "PyPI"},
             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.0"}]}]}
            for name in ("requests", "urllib3")
        ],
    }
    import json

    with store._connect() as conn:
        for name in ("requests", "urllib3"):
            conn.execute(
                "INSERT OR REPLACE INTO advisories VALUES (?, ?, ?)",
                (raw["id"], json.dumps(raw), "2026-01-01"),
            )
            conn.execute(
                "INSERT OR IGNORE INTO package_index VALUES (?, ?, ?)",
                ("PyPI", name, raw["id"]),
            )
    findings = match_packages(
        [Package("requests", "1.0", "requests==1.0"), Package("urllib3", "1.0", "urllib3==1.0")],
        store,
    )
    assert {f.package.name for f in findings} == {"requests", "urllib3"}


def test_fixed_version_uses_the_matching_branch():
    from vulnscout.matching import fixed_version_for

    ranges = (
        AffectedRange(introduced="0", fixed="2.4.6"),
        AffectedRange(introduced="2.5", fixed="3.1.3"),
    )
    assert fixed_version_for("2.4.0", ranges) == "2.4.6"
    assert fixed_version_for("2.5.1", ranges) == "3.1.3"
    assert fixed_version_for("9.0.0", ranges, "9.0.0") == "9.0.0"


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

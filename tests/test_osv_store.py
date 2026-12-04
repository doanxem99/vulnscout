import json
from pathlib import Path

from vulnscout.models import Package
from vulnscout.osv_store import OSVStore, cvss_v3_base_score

FIXTURES = Path(__file__).parent / "fixtures"
PACKAGES = [
    Package("requests", "2.25.0", "requests==2.25.0"),
    Package("pyyaml", "5.3.1", "pyyaml==5.3.1"),
    Package("jinja2", "2.11.2", "jinja2==2.11.2"),
    Package("urllib3", "1.26.4", "urllib3==1.26.4"),
    Package("pyspark", "2.4.0", "pyspark==2.4.0"),
]


def _store(tmp_path: Path) -> OSVStore:
    store = OSVStore(tmp_path / "vulnscout.db")
    store.init_db()
    return store


def test_cvss_v3_base_score():
    assert cvss_v3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss_v3_base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N") == 5.3
    # v3.0 uses the same base formula as v3.1.
    assert cvss_v3_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss_v3_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss_v3_base_score("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H") == 7.8
    assert cvss_v3_base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N") is None
    assert cvss_v3_base_score("CVSS:3.1/AV:X/AC:L") is None


def test_init_db_migrates_legacy_package_index(tmp_path: Path):
    import sqlite3

    db = tmp_path / "legacy.sqlite"
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE package_index (package_name TEXT NOT NULL, advisory_id TEXT NOT NULL, "
            "PRIMARY KEY (package_name, advisory_id))"
        )
        conn.execute("INSERT INTO package_index VALUES ('flask', 'PYSEC-2023-62')")
    store = OSVStore(db)
    store.init_db()
    store.init_db()
    with sqlite3.connect(db) as conn:
        rows = conn.execute(
            "SELECT ecosystem, package_name, advisory_id FROM package_index"
        ).fetchall()
    assert rows == [("PyPI", "flask", "PYSEC-2023-62")]


def test_store_indexes_npm_and_go_separately(tmp_path: Path):
    store = _store(tmp_path)
    data = json.loads((FIXTURES / "sources" / "osv_npm_go.json").read_text(encoding="utf-8"))
    packages = [
        Package("lodash", "4.17.20", "lodash@4.17.20", ecosystem="npm"),
        Package("golang.org/x/text", "v0.3.6", "golang.org/x/text v0.3.6", ecosystem="Go"),
    ]
    assert store.upsert_advisories_from_osv_batch(packages, data) >= 2

    npm_advisories = store.get_advisories_for_package("LODASH", "npm")
    assert npm_advisories
    assert all(a.package_ecosystem == "npm" for a in npm_advisories)
    assert any(a.id == "GHSA-29mw-wpgm-hmr9" for a in npm_advisories)

    go_advisories = store.get_advisories_for_package("golang.org/x/text", "Go")
    assert go_advisories
    assert any(a.id == "GHSA-69ch-w2m2-3vjp" for a in go_advisories)

    assert store.get_advisories_for_package("lodash", "PyPI") == []
    assert store.get_advisories_for_package("golang.org/x/text", "PyPI") == []


def test_sync_sends_each_package_ecosystem(tmp_path: Path):
    import httpx

    store = _store(tmp_path)
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"results": [{"vulns": []}, {"vulns": []}]})

    packages = [
        Package("lodash", "4.17.20", "lodash@4.17.20", ecosystem="npm"),
        Package("golang.org/x/text", "v0.3.6", "x", ecosystem="Go"),
    ]
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        store.sync_packages(packages, client=client)
    queries = seen["body"]["queries"]
    assert queries[0]["package"] == {"name": "lodash", "ecosystem": "npm"}
    assert queries[1]["package"] == {"name": "golang.org/x/text", "ecosystem": "Go"}


def test_store_ingests_osv_batch_and_kev_offline(tmp_path: Path):
    store = _store(tmp_path)
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    kev = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))

    assert store.upsert_advisories_from_osv_batch(PACKAGES, osv) == 55
    assert store.upsert_kev_json(kev) == 1

    requests = store.get_advisories_for_package("Requests")
    assert any(a.id == "GHSA-9hjg-9r4m-mvj7" for a in requests)
    yaml = next(a for a in store.get_advisories_for_package("pyyaml") if a.id == "GHSA-8q59-q68h-6hv4")
    assert yaml.cvss_score == 9.8
    assert yaml.fixed_version == "5.4"
    assert yaml.affected_ranges[0].introduced == "0"
    assert "CVE-2020-14343" in yaml.aliases
    assert store.is_in_kev(yaml) is False

    spark = next(a for a in store.get_advisories_for_package("pyspark") if a.id == "GHSA-4x9r-j582-cgr8")
    assert store.is_in_kev(spark) is True


def test_ingest_is_idempotent(tmp_path: Path):
    store = _store(tmp_path)
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    store.upsert_advisories_from_osv_batch(PACKAGES, osv)
    store.upsert_advisories_from_osv_batch(PACKAGES, osv)
    assert len(store.get_advisories_for_package("requests")) == 8


def test_sync_packages_uses_http_client(tmp_path: Path):
    import httpx

    store = _store(tmp_path)
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    records = {v["id"]: v for r in osv["results"] for v in r["vulns"]}
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            seen["body"] = json.loads(request.content)
            return httpx.Response(200, json=osv)
        vuln_id = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json=records[vuln_id])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        store.sync_packages(PACKAGES, client=client)
    assert seen["body"]["queries"][0] == {
        "package": {"name": "requests", "ecosystem": "PyPI"},
        "version": "2.25.0",
    }
    assert store.get_advisories_for_package("jinja2")


def test_sync_enriches_querybatch_stubs_with_full_records(tmp_path: Path):
    import httpx

    store = _store(tmp_path)
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    full = osv["results"][0]["vulns"][0]
    stub_batch = {"results": [{"vulns": [{"id": full["id"]}]}]}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            return httpx.Response(200, json=stub_batch)
        return httpx.Response(200, json=full)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        store.sync_packages([Package("requests", "2.25.0", "requests==2.25.0")], client=client)
    stored = store.get_advisories_for_package("requests")
    assert stored and stored[0].affected_ranges, "stub was not replaced by the full record"


def test_kev_sync_replaces_stale_entries(tmp_path: Path):
    store = _store(tmp_path)
    kev = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
    stale = {"vulnerabilities": [{"cveID": "CVE-1999-0001", "dateAdded": "1999-01-01", "vulnerabilityName": "stale"}]}
    store.upsert_kev_json(stale)
    store.upsert_kev_json(kev)
    with store._connect() as conn:
        ids = {row[0] for row in conn.execute("SELECT cve_id FROM kev")}
    assert ids == {item["cveID"] for item in kev["vulnerabilities"]}


def test_withdrawn_advisory_is_removed_on_resync(tmp_path: Path):
    import httpx

    store = _store(tmp_path)
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    full = osv["results"][0]["vulns"][0]
    withdrawn = dict(full, withdrawn="2026-11-01T00:00:00Z")
    calls = {"count": 0, "fetches": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            calls["count"] += 1
            if calls["count"] == 1:
                return httpx.Response(200, json={"results": [{"vulns": [{"id": full["id"]}]}]})
            return httpx.Response(200, json={"results": [{"vulns": []}]})
        calls["fetches"] += 1
        return httpx.Response(200, json=full if calls["fetches"] == 1 else withdrawn)

    package = Package("requests", "2.25.0", "requests==2.25.0")
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        store.sync_packages([package], client=client)
        assert store.get_advisories_for_package("requests"), "first sync should store the advisory"
        store.sync_packages([package], client=client)
    assert store.get_advisories_for_package("requests") == []


def test_advisory_absent_from_batch_is_refreshed_or_dropped(tmp_path: Path):
    import httpx

    store = _store(tmp_path)
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    full = osv["results"][0]["vulns"][0]
    corrected = dict(full, summary="Corrected summary")
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/querybatch"):
            calls["count"] += 1
            if calls["count"] == 1:
                return httpx.Response(200, json={"results": [{"vulns": [{"id": full["id"]}]}]})
            return httpx.Response(200, json={"results": [{"vulns": []}]})
        return httpx.Response(200, json=corrected)

    package = Package("requests", "2.25.0", "requests==2.25.0")
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        store.sync_packages([package], client=client)
        store.sync_packages([package], client=client)
    stored = store.get_advisories_for_package("requests")
    assert stored and stored[0].summary == "Corrected summary"


def test_sync_kev_falls_back_to_the_github_mirror(tmp_path: Path):
    import httpx

    from vulnscout.osv_store import DEFAULT_KEV_URL, KEV_FALLBACK_URL

    store = _store(tmp_path)
    kev = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if str(request.url) == DEFAULT_KEV_URL:
            return httpx.Response(403, text="forbidden")
        return httpx.Response(200, json=kev)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert store.sync_kev(client=client) == 1
    assert seen == [DEFAULT_KEV_URL, KEV_FALLBACK_URL]
    assert store.last_kev_source == KEV_FALLBACK_URL


def test_sync_kev_uses_http_client(tmp_path: Path):
    import httpx

    store = _store(tmp_path)
    kev = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=kev)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert store.sync_kev(client=client) == 1

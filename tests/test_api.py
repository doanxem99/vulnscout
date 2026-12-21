import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from vulnscout.api import create_app
from vulnscout.config import Settings
from vulnscout.llm.client import LLMClient, LLMResponse
from vulnscout.models import Package
from vulnscout.osv_store import OSVStore

FIXTURES = Path(__file__).parent / "fixtures"
PACKAGES = [
    Package("requests", "2.25.0", "requests==2.25.0"),
    Package("pyspark", "2.4.0", "pyspark==2.4.0"),
]


class PromptAwareClient(LLMClient):
    """Cites the advisory id that the prompt actually carried."""

    def __init__(self, settings: Settings | None = None):
        self.settings = settings or Settings()
        self.calls = 0

    def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        self.calls += 1
        match = re.search(r"(?:Advisory ID|ID): ([A-Za-z0-9-]+)", user_prompt)
        citation = match.group(1) if match else "GHSA-unknown"
        if "Question:" in user_prompt:
            payload = {
                "answer": "The matched advisory is the relevant one.",
                "citations": [citation],
            }
        else:
            payload = {
                "plain_explanation": "The installed version has a published flaw in this component.",
                "recommended_action": "Upgrade the package to a release without this advisory.",
                "fixed_version": None,
                "citations": [citation],
            }
        return LLMResponse(json.dumps(payload), 100, 50, 8.0, 0.0)


def _app(tmp_path: Path, client=None, settings: Settings | None = None):
    store = OSVStore(tmp_path / "api.db")
    store.init_db()
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    store.upsert_advisories_from_osv_batch(PACKAGES, {"results": [osv["results"][0], osv["results"][4]]})
    settings = settings or Settings(mode="local", db_path=tmp_path / "api.db")
    return create_app(settings, store=store, llm_client=client or PromptAwareClient()), store


def test_api_health_and_dashboard(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    health = client.get("/health").json()
    assert health["status"] == "ok"
    assert health["mode"] == "local"
    assert health["data_updated_at"]
    assert health["online_opt_in"] is False
    assert health["online_provider"] == "DeepSeek API"
    assert health["synced_ecosystems"] == []
    assert health["kev_count"] == 0
    page = client.get("/")
    assert page.status_code == 200
    assert "VulnScout" in page.text
    assert "configured provider" in page.text
    assert "known exploited" in page.text


def test_api_sync_refreshes_osv_and_kev(tmp_path: Path, monkeypatch):
    app, store = _app(tmp_path)
    calls = {}

    def fake_sync_ecosystems(ecosystems, client=None):
        calls["ecosystems"] = ecosystems
        return 7

    def fake_sync_kev(client=None, url=None):
        calls["kev"] = True
        return 2

    monkeypatch.setattr(store, "sync_ecosystems", fake_sync_ecosystems)
    monkeypatch.setattr(store, "sync_kev", fake_sync_kev)
    response = TestClient(app).post(
        "/sync",
        json={"requirements_text": "requests==2.25.0\n", "allow_network": True},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["ecosystems"] == ["PyPI"]
    assert data["advisories"] == 7
    assert data["kev"] == 2
    assert calls == {"ecosystems": ["PyPI"], "kev": True}
    assert "public OSV" in data["notice"]


def test_api_sync_requires_explicit_network_opt_in(tmp_path: Path):
    app, _ = _app(tmp_path)
    response = TestClient(app).post("/sync", json={})
    assert response.status_code == 400
    assert "allow_network=true" in response.json()["detail"]


def test_api_sync_uses_filename_for_ecosystems(tmp_path: Path, monkeypatch):
    app, store = _app(tmp_path)
    seen = []
    monkeypatch.setattr(
        store,
        "sync_ecosystems",
        lambda ecosystems, client=None: seen.append(ecosystems) or 1,
    )
    monkeypatch.setattr(store, "sync_kev", lambda client=None, url=None: 0)
    lock = json.loads(
        (FIXTURES / "sources" / "package-lock.v3.json").read_text(encoding="utf-8")
    )
    response = TestClient(app).post(
        "/sync",
        json={
            "requirements_text": json.dumps(lock),
            "filename": "package-lock.json",
            "kev": False,
            "allow_network": True,
        },
    )
    assert response.status_code == 200
    assert response.json()["ecosystems"] == ["npm"]
    assert seen == [["npm"]]


def test_api_sync_defaults_to_pypi_and_rejects_bad_input(tmp_path: Path, monkeypatch):
    app, store = _app(tmp_path)
    seen = []
    monkeypatch.setattr(
        store,
        "sync_ecosystems",
        lambda ecosystems, client=None: seen.append(ecosystems) or 0,
    )
    monkeypatch.setattr(store, "sync_kev", lambda client=None, url=None: 0)
    client = TestClient(app)
    assert client.post("/sync", json={"allow_network": True}).status_code == 200
    assert seen == [["PyPI"]]
    bad = client.post(
        "/sync", json={"requirements_text": "flask<4.0", "allow_network": True}
    )
    assert bad.status_code == 400
    assert "unsupported operator" in bad.json()["detail"]


def test_api_sync_network_failure_returns_502(tmp_path: Path, monkeypatch):
    import httpx

    app, store = _app(tmp_path)

    def fail(ecosystems, client=None):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(store, "sync_ecosystems", fail)
    response = TestClient(app).post("/sync", json={"allow_network": True})
    assert response.status_code == 502
    assert "Sync failed" in response.json()["detail"]


def test_api_sync_rejects_concurrent_sync(tmp_path: Path, monkeypatch):
    import threading

    app, store = _app(tmp_path)
    entered = threading.Event()
    release = threading.Event()

    def slow(ecosystems, client=None):
        entered.set()
        release.wait(5)
        return 0

    monkeypatch.setattr(store, "sync_ecosystems", slow)
    monkeypatch.setattr(store, "sync_kev", lambda client=None, url=None: 0)
    client = TestClient(app)
    first = {}

    def run_first():
        first["response"] = client.post("/sync", json={"allow_network": True})

    thread = threading.Thread(target=run_first)
    thread.start()
    assert entered.wait(5)
    second = client.post("/sync", json={"allow_network": True})
    release.set()
    thread.join(5)
    assert second.status_code == 409
    assert first["response"].status_code == 200


def test_api_scan_returns_ranked_findings_with_explanations(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    response = client.post("/scan", json={"requirements_text": "requests==2.25.0"})
    assert response.status_code == 200
    data = response.json()
    assert data["findings"]
    first = data["findings"][0]
    assert first["rank"] == 1
    assert first["package"] == "requests"
    assert first["explanation"]["refused"] is False
    assert first["explanation"]["citations"] == [first["advisory"]["id"]]
    assert data["explanations"][0]["finding_id"] == first["advisory"]["id"]
    assert "does not replace one" in data["limits_notice"]
    assert "Local mode" in data["notice"]


def test_api_scan_reports_no_match_without_claiming_safe(tmp_path: Path):
    app, store = _app(tmp_path)
    store.upsert_advisories_from_osv_batch(
        [
            Package("requests", "99.0.0", "requests==99.0.0"),
            Package("flask", "3.0.0", "flask==3.0.0"),
        ],
        {"results": [{"vulns": []}, {"vulns": []}]},
    )
    client = TestClient(app)
    data = client.post("/scan", json={"requirements_text": "requests==99.0.0\nflask==3.0.0"}).json()
    assert data["findings"] == []
    assert data["no_match"] == ["flask", "requests"]
    assert data["not_checked"] == []


def test_api_scan_gate_fails_on_unsynced_package(tmp_path: Path):
    app, _ = _app(tmp_path)
    data = TestClient(app).post(
        "/scan",
        json={"requirements_text": "flask==3.0.0", "fail_on": "any"},
    ).json()
    assert data["not_checked"] == ["flask 3.0.0 (not synced)"]
    assert data["no_match"] == []
    assert data["gate"]["failed"] is True
    assert data["gate"]["not_checked"] == 1


def test_api_scan_accepts_requirement_options_hashes_and_reports_editable(tmp_path: Path):
    app, _ = _app(tmp_path)
    response = TestClient(app).post(
        "/scan",
        json={
            "requirements_text": (
                "--index-url https://pypi.org/simple\n"
                "requests==2.25.0 --hash=sha256:abc \\\n"
                "    --hash=sha256:def\n"
                "-e .\n"
            ),
            "explain": False,
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["findings"]
    assert any("-e ." in item for item in data["not_checked"])


def test_api_gate_reports_unknown_count(tmp_path: Path):
    app, _ = _app(tmp_path)
    data = TestClient(app).post(
        "/scan",
        json={"requirements_text": "pyspark==2.4.0", "fail_on": "high", "explain": False},
    ).json()
    assert data["gate"]["failed"] is True
    assert data["gate"]["unknown"] >= 1


def test_online_notice_lists_package_names_and_versions():
    from vulnscout.api import _online_notice
    from vulnscout.config import Settings as AppSettings

    notice = _online_notice(AppSettings(mode="online"))
    assert "package names and versions" in notice
    assert "only the question and matched advisories" not in notice
    assert "sync" in notice
    assert "without sending your dependency list" in notice


def test_api_notice_distinguishes_model_calls_from_osv_sync(tmp_path: Path):
    app, _ = _app(tmp_path)
    data = TestClient(app).post(
        "/scan", json={"requirements_text": "requests==2.25.0", "explain": False}
    ).json()
    notice = data["notice"]
    assert "remote model" in notice
    assert "sync" in notice
    assert "without sending your dependency list" in notice
    assert "Nothing leaves it" not in notice


def test_api_rejects_invalid_requirements(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    response = client.post("/scan", json={"requirements_text": "flask<4.0"})
    assert response.status_code == 400
    assert "unsupported operator" in response.json()["detail"]


def test_api_rejects_includes_in_supplied_text(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    response = client.post("/scan", json={"requirements_text": "-r /etc/passwd"})
    assert response.status_code == 400
    assert "not allowed" in response.json()["detail"]


def test_api_rejects_invalid_compression_level(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    response = client.post(
        "/scan", json={"requirements_text": "requests==2.25.0", "compression_level": 9}
    )
    assert response.status_code == 422


def test_api_rejects_online_mode_without_deepseek_opt_in(tmp_path: Path):
    settings = Settings(
        mode="local",
        db_path=tmp_path / "api.db",
        online_opt_in=False,
        online_api_key="present-but-unusable",
    )
    app, _ = _app(tmp_path, settings=settings)
    client = TestClient(app)
    for opt_in in (False, True):
        response = client.post(
            "/scan",
            json={
                "requirements_text": "requests==2.25.0",
                "mode": "online",
                "online_opt_in": opt_in,
            },
        )
        assert response.status_code == 400
        assert "has not opted in" in response.json()["detail"]


def test_api_rejects_online_mode_without_api_key(tmp_path: Path):
    settings = Settings(
        mode="local", db_path=tmp_path / "api.db", online_opt_in=True, online_api_key=None
    )
    app, _ = _app(tmp_path, settings=settings)
    client = TestClient(app)
    response = client.post(
        "/scan",
        json={"requirements_text": "requests==2.25.0", "mode": "online", "online_opt_in": True},
    )
    assert response.status_code == 400
    assert "DEEPSEEK_API_KEY" in response.json()["detail"]


def test_api_rejects_oversized_dependency_text(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    response = client.post("/scan", json={"requirements_text": "x" * 2_000_001})
    assert response.status_code == 422


def test_api_rejects_oversized_body_before_parsing(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    response = client.post("/scan", json={"requirements_text": "x" * 8_000_000})
    assert response.status_code == 413


def test_dashboard_exposes_file_input_gate_and_sbom_controls(tmp_path: Path):
    app, _ = _app(tmp_path)
    page = TestClient(app).get("/").text
    for token in (
        'id="dependency-file"',
        'id="fail-on"',
        'id="gate-status"',
        'id="exports"',
        'id="export-status"',
        'id="copy-all"',
        'id="stop-button"',
        'id="retry-button"',
        'id="summary-line"',
        'id="ask-section"',
        'id="scan-status"',
        'id="input-error"',
        'id="ledger-note"',
        'id="data-date"',
        'id="ledger-tools"',
        'id="package-search"',
        'id="severity-filter"',
        'id="sort-mode"',
        'id="toggle-all"',
        'id="ledger-count"',
        'id="filter-empty"',
        "Use minimum",
        "Showing ",
        'class="advanced"',
        "Model summary",
        "Deterministic fix",
        "clears all",
        "package-toggle-button",
        "fixCoverage",
        "Highest published fix",
        "data-format=\"cyclonedx\"",
        "data-format=\"spdx\"",
        'fetch("/sbom"',
        "filename: currentFilename",
        "filename: scannedFilename",
        "fail_on: failOn.value",
        "not_checked",
        "height: 100vh",
        "Rust, Ruby and PHP",
        "Copy all upgrades",
        "Model summary withheld",
        "No gate set",
        "Deterministic fallback",
        'data-package',
        "aria-busy",
    ):
        assert token in page


def test_api_explain_false_returns_matches_without_model_prose(tmp_path: Path):
    fake = PromptAwareClient()
    app, _ = _app(tmp_path, client=fake)
    data = TestClient(app).post(
        "/scan", json={"requirements_text": "requests==2.25.0", "explain": False}
    ).json()
    assert data["findings"]
    assert data["explanations"] == []
    assert fake.calls == 0


def test_api_unpinned_error_hides_server_path(tmp_path: Path):
    app, _ = _app(tmp_path)
    response = TestClient(app).post("/scan", json={"requirements_text": "requests"})
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert "line 1" in detail
    assert "pin it with ==" in detail
    assert str(Path.cwd()) not in detail


def test_api_rejects_an_empty_dependency_list(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    response = client.post("/scan", json={"requirements_text": "# only a comment\n"})
    assert response.status_code == 400
    assert "no dependencies found" in response.json()["detail"]


def test_api_rejects_unknown_gate_level(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    response = client.post(
        "/scan", json={"requirements_text": "requests==2.25.0", "fail_on": "severe"}
    )
    assert response.status_code == 422


def test_api_sbom_never_calls_the_model(tmp_path: Path):
    fake = PromptAwareClient()
    app, _ = _app(tmp_path, client=fake)
    client = TestClient(app)
    text = (FIXTURES / "sources" / "package-lock.v3.json").read_text(encoding="utf-8")
    client.post("/sbom", json={"requirements_text": text, "filename": "package-lock.json"})
    client.post(
        "/sbom",
        json={"requirements_text": text, "filename": "package-lock.json", "format": "spdx"},
    )
    assert fake.calls == 0


def test_api_ask_accepts_a_lockfile_filename(tmp_path: Path):
    client = TestClient(_multi_app(tmp_path))
    text = (FIXTURES / "sources" / "package-lock.v3.json").read_text(encoding="utf-8")
    data = client.post(
        "/ask",
        json={
            "question": "which finding mentions lodash?",
            "requirements_text": text,
            "filename": "package-lock.json",
        },
    ).json()
    assert data["matched_finding_ids"]
    assert any("GHSA" in citation for citation in data["citations"])


def test_api_scans_cargo_and_gemfile(tmp_path: Path):
    from vulnscout.models import Package as Pkg

    store = OSVStore(tmp_path / "extra-api.db")
    store.init_db()
    data = json.loads(
        (FIXTURES / "sources" / "osv_extra.json").read_text(encoding="utf-8")
    )
    store.upsert_advisories_from_osv_batch(
        [
            Pkg("time", "0.1.44", "time@0.1.44", ecosystem="crates.io"),
            Pkg("rack", "2.2.3", "rack (2.2.3)", ecosystem="RubyGems"),
        ],
        data,
    )
    settings = Settings(mode="local", db_path=tmp_path / "extra-api.db")
    client = TestClient(create_app(settings, store=store, llm_client=PromptAwareClient(settings)))

    cargo = (FIXTURES / "sources" / "Cargo.lock").read_text(encoding="utf-8")
    data = client.post(
        "/scan", json={"requirements_text": cargo, "filename": "Cargo.lock"}
    ).json()
    assert any(f["ecosystem"] == "crates.io" for f in data["findings"])

    gems = (FIXTURES / "sources" / "Gemfile.lock").read_text(encoding="utf-8")
    data = client.post(
        "/scan", json={"requirements_text": gems, "filename": "Gemfile.lock"}
    ).json()
    assert any(f["ecosystem"] == "RubyGems" for f in data["findings"])


def test_api_scans_composer_lock(tmp_path: Path):
    from vulnscout.models import Package as Pkg

    store = OSVStore(tmp_path / "composer-api.db")
    store.init_db()
    data = json.loads(
        (FIXTURES / "sources" / "osv_composer.json").read_text(encoding="utf-8")
    )
    store.upsert_advisories_from_osv_batch(
        [Pkg("guzzlehttp/guzzle", "7.4.0", "guzzle", ecosystem="Packagist")], data
    )
    settings = Settings(mode="local", db_path=tmp_path / "composer-api.db")
    client = TestClient(create_app(settings, store=store, llm_client=PromptAwareClient(settings)))
    text = (FIXTURES / "sources" / "composer.lock").read_text(encoding="utf-8")
    data = client.post(
        "/scan", json={"requirements_text": text, "filename": "composer.lock"}
    ).json()
    assert data["source_kind"] == "composer.lock"
    assert any(f["ecosystem"] == "Packagist" for f in data["findings"])


def test_api_ask_answers_with_citations(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    data = client.post(
        "/ask",
        json={"question": "which package is affected by the proxy header leak?", "requirements_text": "requests==2.25.0"},
    ).json()
    assert data["refused"] is False
    assert data["citations"]
    assert data["matched_finding_ids"]
    assert data["answer"]


def _multi_app(tmp_path: Path):
    from vulnscout.models import Package as Pkg

    store = OSVStore(tmp_path / "multi-api.db")
    store.init_db()
    data = json.loads(
        (FIXTURES / "sources" / "osv_npm_go.json").read_text(encoding="utf-8")
    )
    packages = [
        Pkg("lodash", "4.17.20", "lodash@4.17.20", ecosystem="npm"),
        Pkg("golang.org/x/text", "v0.3.6", "x", ecosystem="Go"),
    ]
    store.upsert_advisories_from_osv_batch(packages, data)
    settings = Settings(mode="local", db_path=tmp_path / "multi-api.db")
    return create_app(settings, store=store, llm_client=PromptAwareClient(settings))


def test_api_scans_npm_lockfile_with_gate(tmp_path: Path):
    client = TestClient(_multi_app(tmp_path))
    text = (FIXTURES / "sources" / "package-lock.v3.json").read_text(encoding="utf-8")
    response = client.post(
        "/scan",
        json={
            "requirements_text": text,
            "filename": "package-lock.json",
            "fail_on": "high",
            "compression_level": 2,
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert data["source_kind"] == "package-lock.json"
    assert data["gate"]["level"] == "high"
    assert data["gate"]["failed"] is True
    assert data["gate"]["count"] >= 1
    assert any("demo-workspace" in item for item in data["not_checked"])
    npm_findings = [f for f in data["findings"] if f["ecosystem"] == "npm"]
    assert npm_findings and npm_findings[0]["package"] == "lodash"


def test_api_scans_go_sum(tmp_path: Path):
    client = TestClient(_multi_app(tmp_path))
    text = (FIXTURES / "sources" / "go.sum").read_text(encoding="utf-8")
    data = client.post(
        "/scan", json={"requirements_text": text, "filename": "go.sum"}
    ).json()
    assert data["source_kind"] == "go.sum"
    go_findings = [f for f in data["findings"] if f["ecosystem"] == "Go"]
    assert go_findings and go_findings[0]["package"] == "golang.org/x/text"


def test_api_sbom_cyclonedx_and_spdx(tmp_path: Path):
    client = TestClient(_multi_app(tmp_path))
    text = (FIXTURES / "sources" / "package-lock.v3.json").read_text(encoding="utf-8")

    cdx = client.post(
        "/sbom",
        json={"requirements_text": text, "filename": "package-lock.json", "format": "cyclonedx"},
    )
    assert cdx.status_code == 200
    assert cdx.headers["content-type"].startswith("application/json")
    document = cdx.json()
    assert document["bomFormat"] == "CycloneDX"
    assert any(component["purl"].startswith("pkg:npm/") for component in document["components"])
    assert document["vulnerabilities"]

    spdx = client.post(
        "/sbom",
        json={"requirements_text": text, "filename": "package-lock.json", "format": "spdx"},
    )
    assert spdx.status_code == 200
    assert spdx.headers["content-type"].startswith("text/plain")
    assert spdx.text.startswith("SPDXVersion: SPDX-2.3")
    assert "pkg:npm/" in spdx.text


def test_api_sbom_rejects_unknown_format(tmp_path: Path):
    client = TestClient(_multi_app(tmp_path))
    response = client.post(
        "/sbom", json={"requirements_text": "attrs==24.1.0", "format": "purple"}
    )
    assert response.status_code == 422


def test_api_ask_refuses_without_findings(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    data = client.post(
        "/ask", json={"question": "what should I fix?", "requirements_text": "flask==3.0.0"}
    ).json()
    assert data["refused"] is True
    assert data["citations"] == []

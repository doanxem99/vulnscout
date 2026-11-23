import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from vulnscout.api import create_app
from vulnscout.config import Settings, load_settings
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


def _app(tmp_path: Path, client=None):
    store = OSVStore(tmp_path / "api.db")
    store.init_db()
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    store.upsert_advisories_from_osv_batch(PACKAGES, {"results": [osv["results"][0], osv["results"][4]]})
    settings = Settings(mode="local", db_path=tmp_path / "api.db")
    return create_app(settings, store=store, llm_client=client or PromptAwareClient()), store


def test_api_health_and_dashboard(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    health = client.get("/health").json()
    assert health["status"] == "ok"
    assert health["mode"] == "local"
    assert health["online_opt_in"] is False
    assert health["online_provider"] == "DeepSeek API"
    page = client.get("/")
    assert page.status_code == 200
    assert "VulnScout" in page.text
    assert "configured provider" in page.text
    assert "known exploited" in page.text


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
    app, _ = _app(tmp_path)
    client = TestClient(app)
    data = client.post("/scan", json={"requirements_text": "requests==99.0.0\nflask==3.0.0"}).json()
    assert data["findings"] == []
    assert data["no_match"] == ["flask", "requests"]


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
    app, _ = _app(tmp_path)
    client = TestClient(app)
    response = client.post(
        "/scan",
        json={"requirements_text": "requests==2.25.0", "mode": "online", "online_opt_in": False},
    )
    assert response.status_code == 400
    assert "DeepSeek" in response.json()["detail"]


def test_api_rejects_online_mode_without_api_key(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    response = client.post(
        "/scan",
        json={"requirements_text": "requests==2.25.0", "mode": "online", "online_opt_in": True},
    )
    assert response.status_code == 400
    assert "DEEPSEEK_API_KEY" in response.json()["detail"]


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


def test_api_ask_refuses_without_findings(tmp_path: Path):
    app, _ = _app(tmp_path)
    client = TestClient(app)
    data = client.post(
        "/ask", json={"question": "what should I fix?", "requirements_text": "flask==3.0.0"}
    ).json()
    assert data["refused"] is True
    assert data["citations"] == []

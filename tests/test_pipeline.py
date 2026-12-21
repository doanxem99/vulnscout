import json
import re
from pathlib import Path

from vulnscout.config import Settings
from vulnscout.llm.client import LLMClient, LLMResponse
from vulnscout.models import Package
from vulnscout.osv_store import OSVStore
from vulnscout.pipeline import ask_packages, scan_packages

FIXTURES = Path(__file__).parent / "fixtures"
PACKAGES = [
    Package("requests", "2.25.0", "requests==2.25.0"),
    Package("pyspark", "2.4.0", "pyspark==2.4.0"),
]


class CitingClient(LLMClient):
    """Cites the first advisory id carried by the prompt."""

    def __init__(self):
        self.settings = Settings(mode="local", db_path=Path("unused.db"))
        self.calls = 0

    def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        self.calls += 1
        match = re.search(r"(?:Advisory ID|ID): ([A-Za-z0-9-]+)", user_prompt)
        citation = match.group(1) if match else "GHSA-unknown"
        if "Question:" in user_prompt:
            payload = {"answer": "The matched advisory applies.", "citations": [citation]}
        else:
            payload = {
                "plain_explanation": "The installed version has a published flaw.",
                "recommended_action": "Upgrade to a release without this advisory.",
                "fixed_version": None,
                "citations": [citation],
            }
        return LLMResponse(json.dumps(payload), 10, 5, 1.0, 0.0)


def _store(tmp_path: Path) -> OSVStore:
    store = OSVStore(tmp_path / "pipeline.db")
    store.init_db()
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    store.upsert_advisories_from_osv_batch(
        PACKAGES, {"results": [osv["results"][0], osv["results"][4]]}
    )
    return store


def test_scan_packages_respects_explain_limit(tmp_path: Path):
    client = CitingClient()
    result = scan_packages(
        [Package("requests", "2.25.0", "requests==2.25.0")],
        _store(tmp_path),
        client=client,
        explain_limit=1,
    )
    assert len(result.findings) > 1
    assert len(result.explanations) == 1
    assert client.calls == 1


def test_scan_reports_unsynced_packages_and_excludes_no_match(tmp_path: Path):
    empty = OSVStore(tmp_path / "empty.db")
    empty.init_db()
    result = scan_packages(
        [Package("django", "1.11.0", "django==1.11.0")], empty, explain=False
    )
    assert result.not_checked == ["django 1.11.0 (not synced)"]
    assert result.no_match == []

    seeded = _store(tmp_path)
    result = scan_packages(
        [
            Package("requests", "2.25.0", "requests==2.25.0"),
            Package("flask", "3.0.0", "flask==3.0.0"),
        ],
        seeded,
        explain=False,
    )
    assert result.findings
    assert result.not_checked == ["flask 3.0.0 (not synced)"]
    assert result.no_match == []


def test_ask_packages_returns_a_cited_answer(tmp_path: Path):
    answer = ask_packages(
        "Which advisory affects requests?",
        [Package("requests", "2.25.0", "requests==2.25.0")],
        _store(tmp_path),
        CitingClient(),
    )
    assert answer.answer
    assert answer.citations
    assert not answer.refused


def test_scan_packages_separates_ignored_findings_and_skips_explanations(tmp_path: Path):
    from vulnscout.ignores import IgnoreRule

    store = _store(tmp_path)
    packages = [Package("requests", "2.25.0", "requests==2.25.0")]
    probe = scan_packages(packages, store, explain=False)
    ignored_id = probe.findings[0].advisory.id
    rule = IgnoreRule(ignored_id, "accepted risk")

    client = CitingClient()
    result = scan_packages(packages, store, client=client, ignore_rules=[rule])

    assert all(finding.advisory.id != ignored_id for finding in result.findings)
    assert [item.finding.advisory.id for item in result.ignored_findings] == [ignored_id]
    assert result.ignored_findings[0].rule == rule
    assert len(result.explanations) == len(result.findings)
    assert client.calls == len(result.findings)


def test_scan_packages_gate_ignores_suppressed_findings(tmp_path: Path):
    from vulnscout.ignores import IgnoreRule
    from vulnscout.pipeline import gate_failures

    store = _store(tmp_path)
    packages = [Package("pyspark", "2.4.0", "pyspark==2.4.0")]
    probe = scan_packages(packages, store, explain=False)
    high_ids = {finding.advisory.id for finding in gate_failures(probe.findings, "high")}
    assert high_ids
    rules = [IgnoreRule(advisory_id, "accepted risk") for advisory_id in high_ids]

    result = scan_packages(packages, store, explain=False, ignore_rules=rules)

    assert gate_failures(result.findings, "high") == []
    assert {item.finding.advisory.id for item in result.ignored_findings} == high_ids


def test_scan_packages_ignored_package_is_not_reported_as_no_match(tmp_path: Path):
    from vulnscout.ignores import IgnoreRule

    store = _store(tmp_path)
    packages = [Package("pyspark", "2.4.0", "pyspark==2.4.0")]
    probe = scan_packages(packages, store, explain=False)
    rules = [IgnoreRule(finding.advisory.id, "accepted risk") for finding in probe.findings]

    result = scan_packages(packages, store, explain=False, ignore_rules=rules)

    assert result.findings == []
    assert result.ignored_findings
    assert "pyspark" not in result.no_match

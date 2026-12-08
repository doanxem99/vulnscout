import json
from pathlib import Path

from vulnscout.bench import run_benchmarks
from vulnscout.models import Package
from vulnscout.osv_store import OSVStore
from tests.test_llm_explain import FakeLLMClient

FIXTURES = Path(__file__).parent / "fixtures"
PACKAGES = [
    Package("requests", "2.25.0", "requests==2.25.0"),
    Package("pyyaml", "5.3.1", "pyyaml==5.3.1"),
    Package("jinja2", "2.11.2", "jinja2==2.11.2"),
    Package("urllib3", "1.26.4", "urllib3==1.26.4"),
    Package("pyspark", "2.4.0", "pyspark==2.4.0"),
]


def _store(tmp_path: Path) -> OSVStore:
    store = OSVStore(tmp_path / "bench.db")
    store.init_db()
    osv = json.loads((FIXTURES / "osv_querybatch.json").read_text(encoding="utf-8"))
    kev = json.loads((FIXTURES / "kev_sample.json").read_text(encoding="utf-8"))
    store.upsert_advisories_from_osv_batch(PACKAGES, osv)
    store.upsert_kev_json(kev)
    return store


def test_benchmark_harness_produces_all_six_sections(tmp_path: Path):
    store = _store(tmp_path)
    client = FakeLLMClient(
        {
            "plain_explanation": "Known issue in the parser.",
            "recommended_action": "Upgrade to 5.4.",
            "fixed_version": "5.4",
            "citations": ["GHSA-8q59-q68h-6hv4"],
        }
    )
    report = run_benchmarks(store, local_client=client, cache_db=tmp_path / "cache.db")
    for key in ("matching", "explanations", "compression_levels", "local_vs_online", "caching", "security"):
        assert key in report
    assert report["matching"]["cases"] > 0
    assert report["matching"]["label_source"] == "generated"
    # Generated labels come from the same predicate: this checks wiring, not semantics.
    assert report["matching"]["correct"] == report["matching"]["cases"]
    assert len(report["compression_levels"]) == 3
    assert report["local_vs_online"]["online"] is None
    assert report["security"]["total_cases"] >= 5
    assert report["findings"] > 0


def test_benchmark_reports_online_comparison_when_client_given(tmp_path: Path):
    store = _store(tmp_path)
    client = FakeLLMClient({"plain_explanation": "x", "recommended_action": "y", "fixed_version": None, "citations": ["GHSA-1"]})
    report = run_benchmarks(
        store, local_client=client, online_client=client, cache_db=tmp_path / "cache2.db"
    )
    assert report["local_vs_online"]["online"]["model"] == client.model
    assert report["local_vs_online"]["online"]["cost_usd_per_question"] >= 0.0


def test_benchmark_uses_hand_labelled_cases(tmp_path: Path):
    store = _store(tmp_path)
    client = FakeLLMClient({"plain_explanation": "x", "recommended_action": "y", "fixed_version": None, "citations": ["GHSA-1"]})
    cases = [
        {"package": "requests", "version": "2.25.0", "expected_affected": True},
        {"package": "requests", "version": "2.33.0", "expected_affected": False},
    ]
    report = run_benchmarks(
        store, local_client=client, cache_db=tmp_path / "cache4.db", matching_cases=cases
    )
    assert report["matching"]["label_source"] == "labelled"
    assert report["matching"]["cases"] == 2
    assert report["matching"]["accuracy"] == 1.0


def test_benchmark_derives_packages_from_store_when_not_given(tmp_path: Path):
    store = _store(tmp_path)
    client = FakeLLMClient("{}")
    report = run_benchmarks(store, local_client=client, cache_db=tmp_path / "cache3.db")
    assert report["packages"] == 5
    assert report["explanations"]["grounded_share"] == 0.0

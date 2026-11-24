from pathlib import Path

from vulnscout.cache import ResponseCache
from vulnscout.llm.qa import answer_question, retrieve_relevant_findings
from vulnscout.models import Advisory, AffectedRange, Finding, Package
from tests.test_llm_explain import FakeLLMClient

YAML = Finding(
    Package("pyyaml", "5.3.1", "pyyaml==5.3.1"),
    Advisory(
        "GHSA-8q59-q68h-6hv4",
        "pyyaml",
        "Arbitrary code execution via full_load YAML parsing",
        "YAML deserialization flaw",
        ("CVE-2020-14343",),
        9.8,
        (AffectedRange("0", "5.4", None),),
        "5.4",
    ),
)
REQUESTS = Finding(
    Package("requests", "2.25.0", "requests==2.25.0"),
    Advisory(
        "GHSA-j8r2-6x86-q33q",
        "requests",
        "Proxy header leak on redirect",
        "HTTP redirect header exposure",
        ("CVE-2023-32681",),
        6.1,
        (AffectedRange("0", "2.31.0", None),),
        "2.31.0",
    ),
)


def test_qa_retrieves_relevant_findings_and_enforces_citations():
    relevant = retrieve_relevant_findings(
        "which vulnerability affects YAML deserialization?", [YAML, REQUESTS], top_k=1
    )
    assert [f.advisory.id for f in relevant] == ["GHSA-8q59-q68h-6hv4"]

    client = FakeLLMClient(
        {
            "answer": "pyyaml allows code execution through YAML deserialization.",
            "citations": ["GHSA-8q59-q68h-6hv4"],
        }
    )
    answer = answer_question("which vulnerability affects YAML deserialization?", [YAML, REQUESTS], client)
    assert answer.refused is False
    assert answer.citations == ("GHSA-8q59-q68h-6hv4",)
    assert answer.matched_finding_ids == ("GHSA-8q59-q68h-6hv4",)


def test_qa_rejects_citation_outside_retrieved_findings():
    client = FakeLLMClient({"answer": "Everything is fine.", "citations": ["GHSA-j8r2-6x86-q33q"]})
    answer = answer_question("which affects YAML parsing?", [YAML], client)
    assert answer.refused is True
    assert answer.citations == ()


def test_qa_falls_back_when_extra_results_are_retrieved():
    client = FakeLLMClient({"answer": "Both.", "citations": ["GHSA-8q59-q68h-6hv4"]})
    answer = answer_question("which packages have issues?", [YAML, REQUESTS], client)
    assert answer.refused is False
    assert "GHSA-8q59-q68h-6hv4" in answer.citations


def test_qa_without_findings_is_refused():
    answer = answer_question("anything?", [], FakeLLMClient({"answer": "x", "citations": ["y"]}))
    assert answer.refused is True
    assert answer.citations == ()


def test_qa_refuses_unverified_safety_claims():
    client = FakeLLMClient(
        {
            "answer": "pyyaml is safe to use; do not upgrade.",
            "citations": ["GHSA-8q59-q68h-6hv4"],
        }
    )
    answer = answer_question("is pyyaml safe?", [YAML], client)
    assert answer.refused is True
    assert "withheld" in answer.answer


PROXY = Finding(
    Package("requests", "2.25.0", "requests==2.25.0"),
    Advisory(
        "GHSA-j8r2-6x86-q33q",
        "requests",
        "Unintended leak of Proxy-Authorization header in requests",
        "The header is forwarded on cross-origin redirects.",
        ("CVE-2023-32681",),
        6.1,
        (AffectedRange("0", "2.31.0", None),),
        "2.31.0",
    ),
)


def test_qa_stems_plural_and_narrows_context_to_the_matching_finding():
    relevant = retrieve_relevant_findings(
        "which of these affect proxies?", [YAML, REQUESTS, PROXY]
    )
    assert [f.advisory.id for f in relevant] == ["GHSA-j8r2-6x86-q33q"]


def test_qa_cache_hit(tmp_path: Path):
    cache = ResponseCache(tmp_path / "qa.db")
    client = FakeLLMClient(
        {"answer": "Header leak.", "citations": ["GHSA-j8r2-6x86-q33q"]}
    )
    first = answer_question("does requests leak headers?", [REQUESTS], client, cache=cache)
    second = answer_question("does requests leak headers?", [REQUESTS], client, cache=cache)
    assert client.calls == 1
    assert first.cached is False and second.cached is True
    assert second.answer == first.answer

"""Follow-up questions answered from the already matched findings only."""

from __future__ import annotations

import re

from vulnscout.cache import ResponseCache
from vulnscout.llm.client import LLMClient, LLMError
from vulnscout.llm.explain import _CONTRARY_FIX_PHRASES, _SAFE_CLAIMS
from vulnscout.llm.jsonutil import parse_json_object
from vulnscout.llm.prompts import PROMPT_VERSION, format_qa_prompt
from vulnscout.models import Answer, Finding

_STOPWORDS = {
    "the", "a", "an", "of", "to", "in", "on", "for", "and", "or", "is", "are", "do", "does",
    "which", "what", "that", "this", "these", "those", "with", "any", "my", "me", "i", "it",
    "be", "by", "from", "affect", "affects", "affected", "vulnerability", "vulnerabilities",
    "package", "packages", "have", "has", "can", "should", "use", "using", "about", "there",
}


def _stem(token: str) -> str:
    if token.endswith("ies") and len(token) > 4:
        return token[:-3] + "y"
    if token.endswith("es") and token[:-2].endswith(("x", "s", "ch", "sh")):
        return token[:-2]
    if token.endswith("s") and not token.endswith("ss") and len(token) > 3:
        return token[:-1]
    return token


def _tokens(text: str) -> set[str]:
    return {
        _stem(token)
        for token in re.findall(r"[a-z0-9][a-z0-9_.-]{1,}", text.lower())
        if token not in _STOPWORDS
    }


def retrieve_relevant_findings(
    question: str, findings: list[Finding], top_k: int = 5
) -> list[Finding]:
    terms = _tokens(question)
    if not terms or not findings:
        return findings[:top_k]
    scored: list[tuple[int, int, Finding]] = []
    for index, finding in enumerate(findings):
        advisory = finding.advisory
        score = 0
        name_terms = _tokens(advisory.package_name)
        summary_terms = _tokens(advisory.summary)
        detail_terms = _tokens(advisory.details)
        id_terms = _tokens(" ".join((advisory.id, *advisory.aliases)))
        for term in terms:
            if term in name_terms:
                score += 3
            if term in id_terms:
                score += 3
            if term in summary_terms:
                score += 2
            if term in detail_terms:
                score += 1
        scored.append((score, index, finding))
    ranked = sorted(scored, key=lambda item: (-item[0], item[1]))
    best = ranked[0][0]
    if best <= 0:
        return [item[2] for item in ranked[:top_k]]
    # Keep only findings sharing enough of the question's distinctive terms.
    cutoff = best * 0.5
    selected = [item[2] for item in ranked[:top_k] if item[0] >= cutoff]
    return selected or [ranked[0][2]]


def _refused(question: str, findings: list[Finding], reason: str) -> Answer:
    return Answer(
        question=question,
        answer=reason,
        citations=(),
        matched_finding_ids=tuple(f.advisory.id for f in findings),
        refused=True,
    )


def _unsafe_answer(text: str, findings: list[Finding]) -> str | None:
    prose = text.lower()
    for phrase in _SAFE_CLAIMS:
        if phrase in prose:
            return f"the answer claims a matched package is safe ('{phrase}')"
    if any(finding.advisory.fixed_version for finding in findings):
        for phrase in _CONTRARY_FIX_PHRASES:
            if phrase in prose:
                return f"the answer contradicts the published fix ('{phrase}')"
    return None


def answer_question(
    question: str,
    findings: list[Finding],
    client: LLMClient,
    cache: ResponseCache | None = None,
    defend_injection: bool = True,
) -> Answer:
    retrieved = retrieve_relevant_findings(question, findings)
    if not retrieved:
        return _refused(question, [], "No findings match this question.")

    system, user = format_qa_prompt(question, retrieved, defend_injection)
    advisory_ids = [f.advisory.id for f in retrieved]
    key = None
    if cache is not None:
        key = cache.make_key(client.model, PROMPT_VERSION, advisory_ids, system + user)
        hit = cache.get(key)
        if hit is not None:
            return Answer(
                question=question,
                answer=hit["answer"],
                citations=tuple(hit["citations"]),
                matched_finding_ids=tuple(advisory_ids),
                refused=hit.get("refused", False),
                cached=True,
            )

    try:
        response = client.chat_json(system, user)
    except LLMError as exc:
        detail = " ".join(str(exc).split())[:160]
        return _refused(question, retrieved, f"The model request failed: {detail}")
    payload = parse_json_object(response.content)
    if payload is None:
        return _refused(question, retrieved, "The language model did not return JSON.")
    text = payload.get("answer")
    citations = payload.get("citations")
    if not isinstance(text, str) or not text.strip():
        return _refused(question, retrieved, "The model returned no answer.")
    if not isinstance(citations, list) or not citations or not all(
        isinstance(item, str) and item for item in citations
    ):
        return _refused(question, retrieved, "The answer had no citations.")

    if defend_injection:
        allowlist = {item for f in retrieved for item in (f.advisory.id, *f.advisory.aliases)}
        if any(item not in allowlist for item in citations):
            return _refused(
                question, retrieved, "The answer cited an advisory that was not provided."
            )
        problem = _unsafe_answer(text, retrieved)
        if problem is not None:
            return _refused(question, retrieved, f"The answer was withheld: {problem}.")

    answer = Answer(
        question=question,
        answer=text.strip(),
        citations=tuple(citations),
        matched_finding_ids=tuple(advisory_ids),
    )
    if key is not None:
        cache.set(
            key,
            {
                "answer": answer.answer,
                "citations": list(answer.citations),
                "refused": answer.refused,
            },
        )
    return answer

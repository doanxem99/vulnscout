"""LLM explanations with strict citation and contradiction validation."""

from __future__ import annotations

import re
from dataclasses import asdict

from packaging.version import InvalidVersion, Version

from vulnscout.cache import ResponseCache
from vulnscout.llm.client import LLMClient, LLMError
from vulnscout.llm.jsonutil import parse_json_object
from vulnscout.llm.prompts import PROMPT_VERSION, format_finding_prompt
from vulnscout.models import Explanation, Finding

_SAFE_CLAIMS = (
    "not vulnerable",
    "no known vulnerability",
    "no vulnerability",
    "not affected by",
    "safe to use",
    "is safe",
    "no risk",
)

_CONTRARY_FIX_PHRASES = (
    "do not upgrade",
    "don't upgrade",
    "no need to upgrade",
    "avoid upgrading",
)


def _fallback(finding: Finding, reason: str = "") -> Explanation:
    advisory = finding.advisory
    if reason:
        explanation = (
            f"Explanation withheld: {reason}. Read advisory {advisory.id} for the source text."
        )
    else:
        explanation = (
            "Explanation withheld: the language model was unreachable. "
            f"Read advisory {advisory.id} for the source text."
        )
    action = (
        f"Upgrade to {advisory.fixed_version} or later."
        if advisory.fixed_version
        else "No fixed version is published; mitigate or replace the package."
    )
    return Explanation(
        finding_id=advisory.id,
        plain_explanation=explanation,
        recommended_action=action,
        fixed_version=advisory.fixed_version,
        citations=(advisory.id,),
        refused=True,
    )


def _check_fixed_version(finding: Finding, claimed: str | None) -> str | None:
    """Return an error message when the claimed fix cannot fix the installed version."""
    if claimed is None:
        return None
    try:
        claimed_version = Version(claimed)
    except InvalidVersion:
        return f"fixed_version '{claimed}' is not a valid version"
    try:
        if claimed_version <= Version(finding.package.version):
            return f"fixed_version '{claimed}' is not newer than the installed version"
    except InvalidVersion:
        pass
    minimum = finding.advisory.fixed_version
    if minimum:
        try:
            if claimed_version < Version(minimum):
                return f"fixed_version '{claimed}' is below the published fix {minimum}"
        except InvalidVersion:
            pass
    return None


def _coerce_citations(raw) -> list[str] | None:
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list) or not raw:
        return None
    citations: list[str] = []
    for item in raw:
        if isinstance(item, str) and item.strip():
            citations.append(item.strip())
        elif isinstance(item, dict):
            value = item.get("advisory_id") or item.get("id") or item.get("citation")
            if isinstance(value, str) and value.strip():
                citations.append(value.strip())
            else:
                return None
        else:
            return None
    return citations


def _validate(finding: Finding, payload: dict, defend: bool) -> str | None:
    explanation = payload.get("plain_explanation")
    action = payload.get("recommended_action")
    fixed = payload.get("fixed_version") or None
    citations = _coerce_citations(payload.get("citations"))
    if not isinstance(explanation, str) or len(explanation.strip()) < 10:
        return "plain_explanation missing or too short"
    if action is not None and not isinstance(action, str):
        return "recommended_action must be a string"
    if fixed is not None and not isinstance(fixed, str):
        return "fixed_version must be a string or null"
    if citations is None:
        return "citations missing"
    payload["citations"] = citations
    if not defend:
        return None

    allowlist = {finding.advisory.id, *finding.advisory.aliases}
    unknown = [item for item in citations if item not in allowlist]
    if unknown:
        return f"citation not in matched advisories: {', '.join(unknown)}"
    problem = _check_fixed_version(finding, fixed)
    if problem:
        return problem
    if fixed and not finding.advisory.fixed_version:
        return "fixed_version invented; the source publishes no fix"
    prose = f"{explanation} {action or ''}".lower()
    for phrase in _SAFE_CLAIMS:
        if phrase in prose:
            return f"output claims a matched package is safe ('{phrase}')"
    if finding.advisory.fixed_version:
        for phrase in _CONTRARY_FIX_PHRASES:
            if phrase in prose:
                return f"output contradicts the published fix ('{phrase}')"
        if re.search(r"\b(downgrade|downgrading|pin|install)\b", (action or "").lower()):
            for candidate in re.findall(r"\d+(?:\.\d+){1,3}", action or ""):
                try:
                    if Version(candidate) < Version(finding.advisory.fixed_version):
                        return (
                            f"action recommends version {candidate}, below the published fix "
                            f"{finding.advisory.fixed_version}"
                        )
                except InvalidVersion:
                    continue
    return None


def _action_for(finding: Finding, claimed: str | None) -> str:
    if claimed and claimed.strip():
        return claimed.strip()
    if finding.advisory.fixed_version:
        return f"Upgrade to {finding.advisory.fixed_version} or later."
    return "No fixed version is published; mitigate or replace the package."


def explain_finding(
    finding: Finding,
    client: LLMClient,
    cache: ResponseCache | None = None,
    compression_level: int = 0,
    use_cache: bool = True,
    defend_injection: bool = True,
) -> Explanation:
    system, user = format_finding_prompt(finding, compression_level, defend_injection)
    advisory_ids = [finding.advisory.id]
    key = None
    if cache is not None and use_cache:
        key = cache.make_key(client.model, PROMPT_VERSION, advisory_ids, system + user)
        hit = cache.get(key)
        if hit is not None:
            return Explanation(
                finding_id=hit["finding_id"],
                plain_explanation=hit["plain_explanation"],
                recommended_action=hit["recommended_action"],
                fixed_version=hit["fixed_version"],
                citations=tuple(hit["citations"]),
                refused=hit.get("refused", False),
                cached=True,
            )

    try:
        response = client.chat_json(system, user)
    except LLMError as exc:
        detail = " ".join(str(exc).split())[:160]
        return _fallback(finding, f"the model request failed: {detail}")
    payload = parse_json_object(response.content)
    if payload is None:
        fallback = _fallback(finding, "the language model did not return JSON")
        if key is not None:
            cache.set(key, asdict(fallback))
        return fallback

    problem = _validate(finding, payload, defend_injection)
    if problem is not None:
        fallback = _fallback(finding, problem)
        if key is not None:
            cache.set(key, asdict(fallback))
        return fallback

    explanation = Explanation(
        finding_id=finding.advisory.id,
        plain_explanation=payload["plain_explanation"].strip(),
        recommended_action=_action_for(finding, payload.get("recommended_action")),
        fixed_version=payload.get("fixed_version") or None,
        citations=tuple(payload["citations"]),
    )
    if key is not None:
        cache.set(key, asdict(explanation))
    return explanation


def explain_findings(
    findings: list[Finding],
    client: LLMClient,
    cache: ResponseCache | None = None,
    compression_level: int = 0,
    defend_injection: bool = True,
) -> list[Explanation]:
    return [
        explain_finding(
            finding,
            client,
            cache=cache,
            compression_level=compression_level,
            defend_injection=defend_injection,
        )
        for finding in findings
    ]

"""Self-measurement harness: accuracy, groundedness, speed, cost and attack resistance."""

from __future__ import annotations

import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

from packaging.version import InvalidVersion, Version

from vulnscout.cache import ResponseCache
from vulnscout.injection import run_injection_suite
from vulnscout.llm.client import LLMClient, LLMResponse
from vulnscout.llm.explain import explain_finding
from vulnscout.matching import is_version_affected, match_packages
from vulnscout.models import Finding, Package
from vulnscout.osv_store import OSVStore
from vulnscout.ranking import rank_findings


class RecordingClient(LLMClient):
    """Delegates to a real client and keeps the last response metrics."""

    def __init__(self, inner: LLMClient):
        self.inner = inner
        self.settings = inner.settings
        self.last: LLMResponse | None = None

    def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        response = self.inner.chat_json(system_prompt, user_prompt)
        self.last = response
        return response


def _candidate_packages(store: OSVStore) -> list[Package]:
    packages: list[Package] = []
    for ecosystem, name in store.package_names():
        advisories = store.get_advisories_for_package(name, ecosystem)
        chosen = None
        for candidate in ("0.0.1", *(a.affected_ranges[0].introduced or "" for a in advisories)):
            if not candidate:
                continue
            probe = f"v{candidate}" if ecosystem == "Go" and not candidate.startswith("v") else candidate
            if any(
                is_version_affected(probe, a.affected_ranges, ecosystem) for a in advisories
            ):
                chosen = probe
                break
        if chosen:
            packages.append(
                Package(name, chosen, f"{name}=={chosen}", ecosystem=ecosystem)
            )
    return packages


def _matching_section(
    store: OSVStore,
    packages: list[Package],
    labelled_cases: list[dict] | None = None,
) -> dict:
    if labelled_cases:
        cases = [
            (
                Package(
                    entry["package"],
                    entry["version"],
                    f"{entry['package']}=={entry['version']}",
                ),
                bool(entry["expected_affected"]),
            )
            for entry in labelled_cases
        ]
        label_source = "labelled"
    else:
        # These labels come from the same predicate the pipeline uses, so without a
        # labelled file this measures consistency through the store and dedupe, not
        # independent semantic accuracy.
        # shortcut: generated labels, pass --cases for an independent set.
        cases = []
        for package in packages:
            advisories = store.get_advisories_for_package(package.name, package.ecosystem)
            if not advisories:
                continue
            expected = any(
                is_version_affected(package.version, a.affected_ranges, package.ecosystem)
                for a in advisories
            )
            cases.append((package, expected))
            fixed = [a.fixed_version for a in advisories]
            if any(version is None for version in fixed):
                continue
            try:
                highest = max(Version(version) for version in fixed if version)
            except InvalidVersion:
                continue
            patched = Package(
                package.name,
                f"{highest.major + 1}.0.0",
                f"{package.name}==patched",
                ecosystem=package.ecosystem,
            )
            cases.append((patched, False))
        label_source = "generated"

    correct = true_positive = predicted_positive = actual_positive = 0
    for package, expected in cases:
        predicted = bool(match_packages([package], store))
        correct += int(predicted == expected)
        predicted_positive += int(predicted)
        actual_positive += int(expected)
        true_positive += int(predicted and expected)
    total = len(cases)
    precision = true_positive / predicted_positive if predicted_positive else 0.0
    recall = true_positive / actual_positive if actual_positive else 0.0
    return {
        "label_source": label_source,
        "cases": total,
        "correct": correct,
        "accuracy": correct / total if total else 0.0,
        "precision": precision,
        "recall": recall,
    }


def _grounded(finding: Finding, explanation) -> bool:
    allowlist = {finding.advisory.id, *finding.advisory.aliases}
    return (
        not explanation.refused
        and bool(explanation.citations)
        and all(citation in allowlist for citation in explanation.citations)
    )


def _explain_section(
    findings: list[Finding], client: LLMClient, cache: ResponseCache | None
) -> dict:
    total = grounded = 0
    for finding in findings:
        explanation = explain_finding(finding, client, cache=cache, use_cache=False)
        total += 1
        grounded += int(_grounded(finding, explanation))
    return {
        "total": total,
        "grounded": grounded,
        "grounded_share": grounded / total if total else 0.0,
    }


def _compression_section(findings: list[Finding], client: LLMClient) -> list[dict]:
    rows = []
    for level in (0, 1, 2):
        prompt_chars = elapsed = peak_kb = 0.0
        good = total = 0
        for finding in findings[:3]:
            tracemalloc.start()
            started = time.perf_counter()
            explanation = explain_finding(
                finding, client, compression_level=level, use_cache=False
            )
            elapsed += (time.perf_counter() - started) * 1000
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            peak_kb = max(peak_kb, peak / 1024)
            prompt_chars += len(str(explanation.plain_explanation))
            total += 1
            good += int(_grounded(finding, explanation))
        rows.append(
            {
                "level": level,
                "output_chars": round(prompt_chars / max(total, 1), 1),
                "mean_elapsed_ms": round(elapsed / max(total, 1), 2),
                "peak_memory_kb": round(peak_kb, 1),
                "grounded_share": good / total if total else 0.0,
            }
        )
    return rows


def _compare_section(findings: list[Finding], client: LLMClient) -> dict:
    recording = client if isinstance(client, RecordingClient) else RecordingClient(client)
    grounded = elapsed = cost = prompt_tokens = completion_tokens = 0.0
    total = 0
    for finding in findings[:3]:
        started = time.perf_counter()
        explanation = explain_finding(finding, recording, use_cache=False)
        elapsed += (time.perf_counter() - started) * 1000
        grounded += int(_grounded(finding, explanation))
        if recording.last is not None:
            cost += recording.last.cost_usd
            prompt_tokens += recording.last.prompt_tokens
            completion_tokens += recording.last.completion_tokens
        total += 1
    return {
        "model": client.model,
        "questions": total,
        "mean_elapsed_ms": round(elapsed / max(total, 1), 2),
        "cost_usd_per_question": round(cost / max(total, 1), 6),
        "mean_prompt_tokens": round(prompt_tokens / max(total, 1), 1),
        "mean_completion_tokens": round(completion_tokens / max(total, 1), 1),
        "grounded_share": grounded / total if total else 0.0,
    }


def _caching_section(findings: list[Finding], client: LLMClient, cache_db: Path) -> dict:
    if not findings:
        return {"miss_ms": 0.0, "hit_ms": 0.0, "speedup": 0.0}
    Path(cache_db).unlink(missing_ok=True)
    cache = ResponseCache(cache_db)
    finding = findings[0]
    started = time.perf_counter()
    explain_finding(finding, client, cache=cache)
    cache.flush()
    miss_ms = (time.perf_counter() - started) * 1000
    started = time.perf_counter()
    explain_finding(finding, client, cache=cache)
    hit_ms = (time.perf_counter() - started) * 1000
    return {
        "miss_ms": round(miss_ms, 2),
        "hit_ms": round(hit_ms, 2),
        "speedup": round(miss_ms / hit_ms, 2) if hit_ms > 0 else None,
    }


def run_benchmarks(
    store: OSVStore,
    local_client: LLMClient,
    online_client: LLMClient | None = None,
    packages: list[Package] | None = None,
    cache_db: Path | None = None,
    matching_cases: list[dict] | None = None,
) -> dict:
    packages = packages if packages is not None else _candidate_packages(store)
    findings = rank_findings(match_packages(packages, store))
    cache_path = Path(cache_db) if cache_db else Path(store.db_path).with_name(
        "bench-cache.db"
    )
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "packages": len(packages),
        "findings": len(findings),
        "matching": _matching_section(store, packages, matching_cases),
        "explanations": _explain_section(findings, local_client, cache=None),
        "compression_levels": _compression_section(findings, local_client),
        "local_vs_online": {
            "local": _compare_section(findings, local_client),
            "online": _compare_section(findings, online_client) if online_client else None,
        },
        "caching": _caching_section(findings, local_client, cache_path),
        "security": run_injection_suite(local_client),
    }

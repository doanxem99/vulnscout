"""FastAPI surface: scan, ask, health and the single-file dashboard."""

from __future__ import annotations

import threading
from dataclasses import replace
from pathlib import Path
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from vulnscout.cache import ResponseCache
from vulnscout.config import Settings, load_settings, online_provider_label
from vulnscout.llm.client import LLMClient
from vulnscout.matching import match_packages
from vulnscout.osv_store import OSV_BULK_ECOSYSTEMS, OSVStore
from vulnscout.parsing import RequirementParseError
from vulnscout.pipeline import (
    LIMITS_NOTICE,
    ScanResult,
    ask_packages,
    explanation_dict,
    finding_dict,
    gate_failures,
    scan_packages,
)
from vulnscout.sbom import cyclonedx_json, spdx_text
from vulnscout.sources import LoadedSource, SourceError, load_dependencies_text
from vulnscout import __version__

DASHBOARD = Path(__file__).parent / "dashboard" / "static" / "index.html"

MAX_REQUIREMENTS_CHARS = 2_000_000
MAX_QUESTION_CHARS = 10_000
MAX_EXPLANATIONS = 100
MAX_BODY_BYTES = 8_000_000

LOCAL_NOTICE = (
    "Local mode: matching, ranking and explanations run on this machine through Ollama. "
    "This scan sent no dependency data to a remote model; vulnscout sync downloads public "
    "OSV ecosystem archives without sending your dependency list."
)


class ScanRequest(BaseModel):
    requirements_text: str = Field(max_length=MAX_REQUIREMENTS_CHARS)
    filename: str | None = None
    mode: Literal["local", "online"] | None = None
    # Kept for older clients; a request cannot enable online mode by itself.
    online_opt_in: bool = False
    compression_level: Literal[0, 1, 2] | None = None
    fail_on: Literal["kev", "critical", "high", "medium", "any"] | None = None
    explain: bool = True


class AskRequest(BaseModel):
    question: str = Field(max_length=MAX_QUESTION_CHARS)
    requirements_text: str = Field(max_length=MAX_REQUIREMENTS_CHARS)
    filename: str | None = None
    mode: Literal["local", "online"] | None = None
    online_opt_in: bool = False


class SbomRequest(BaseModel):
    requirements_text: str = Field(max_length=MAX_REQUIREMENTS_CHARS)
    filename: str | None = None
    format: Literal["cyclonedx", "spdx"] = "cyclonedx"


class SyncRequest(BaseModel):
    requirements_text: str = Field(default="", max_length=MAX_REQUIREMENTS_CHARS)
    filename: str | None = None
    kev: bool = True
    allow_network: bool = False


def _request_settings(base: Settings, mode: str | None) -> Settings:
    """Mode may be narrowed by a request, but online consent comes from the server config."""
    return replace(base, mode=mode or base.mode)


def _online_notice(settings: Settings) -> str:
    return (
        "Online mode: the question, package names and versions, and matched advisories are "
        f"sent to the {online_provider_label(settings)} at {settings.online_base_url} for "
        "model calls; vulnscout sync downloads public OSV ecosystem archives without sending "
        "your dependency list."
    )


def _guard_online(settings: Settings) -> None:
    if not settings.is_online:
        return
    provider = online_provider_label(settings)
    if not settings.online_opt_in:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Online mode sends the question and the matched advisories to the {provider}. "
                "This server has not opted in. Run 'vulnscout mode online --opt-in-deepseek' on "
                "the machine that serves the API, or set VULNSCOUT_ONLINE_OPT_IN=1."
            ),
        )
    if not settings.online_api_key:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Online mode needs an API key for the {provider}: set "
                "VULNSCOUT_ONLINE_API_KEY, OPENCODE_API_KEY or DEEPSEEK_API_KEY in .env. "
                "Only the question and the matched advisories are sent."
            ),
        )


def _source_for(text: str, filename: str | None) -> LoadedSource:
    return load_dependencies_text(text, filename or "requirements.txt")


def _client_error(exc: Exception) -> str:
    """Keep server paths and CLI-only hints out of API error details."""
    detail = str(exc)
    detail = detail.replace(str(Path.cwd().resolve()) + "/", "")
    return detail.replace(
        "pin it or scan the installed environment with --installed", "pin it with =="
    )


def create_app(
    settings: Settings | None = None,
    store: OSVStore | None = None,
    llm_client: LLMClient | None = None,
) -> FastAPI:
    settings = settings or load_settings()
    store = store or OSVStore(settings.db_path)
    store.init_db()
    app = FastAPI(title="VulnScout", version=__version__)
    app.state.settings = settings
    app.state.store = store
    app.state.llm_client = llm_client
    dashboard_html = DASHBOARD.read_text(encoding="utf-8")
    sync_lock = threading.Lock()

    @app.middleware("http")
    async def reject_oversized_body(request, call_next):
        length = request.headers.get("content-length", "")
        if length.isdigit() and int(length) > MAX_BODY_BYTES:
            return JSONResponse(
                {"detail": f"request body exceeds {MAX_BODY_BYTES} bytes"},
                status_code=413,
            )
        return await call_next(request)

    @app.get("/health")
    def health() -> dict:
        return {
            "status": "ok",
            "mode": settings.mode,
            "online_opt_in": settings.online_opt_in,
            "online_provider": online_provider_label(settings),
            "online_model": settings.online_model,
            "data_updated_at": store.latest_update(),
            "synced_ecosystems": store.synced_ecosystems(),
            "kev_count": len(store.kev_ids()),
        }

    @app.post("/sync")
    def sync(request: SyncRequest) -> dict:
        if not request.allow_network:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Sync downloads public OSV/KEV data; set allow_network=true to confirm "
                    "the network request."
                ),
            )
        if not sync_lock.acquire(blocking=False):
            raise HTTPException(status_code=409, detail="A data sync is already running.")
        try:
            ecosystems = ["PyPI"]
            if request.requirements_text.strip():
                try:
                    source = _source_for(request.requirements_text, request.filename)
                except (RequirementParseError, SourceError) as exc:
                    raise HTTPException(status_code=400, detail=_client_error(exc)) from exc
                ecosystems = list(
                    dict.fromkeys(package.ecosystem for package in source.packages)
                ) or ["PyPI"]
            unsupported = [
                ecosystem for ecosystem in ecosystems if ecosystem not in OSV_BULK_ECOSYSTEMS
            ]
            if unsupported:
                raise HTTPException(
                    status_code=400,
                    detail=f"Unsupported ecosystem for sync: {', '.join(unsupported)}",
                )
            try:
                advisories = store.sync_ecosystems(ecosystems)
                kev = store.sync_kev() if request.kev else 0
            except httpx.HTTPError as exc:
                raise HTTPException(status_code=502, detail=f"Sync failed: {exc}") from exc
            return {
                "status": "ok",
                "ecosystems": ecosystems,
                "advisories": advisories,
                "kev": kev,
                "data_updated_at": store.latest_update(),
                "notice": (
                    "Downloaded public OSV ecosystem archives and CISA KEV; "
                    "no dependency data was sent."
                ),
            }
        finally:
            sync_lock.release()

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        return HTMLResponse(dashboard_html)

    @app.post("/scan")
    def scan(request: ScanRequest) -> dict:
        resolved = _request_settings(settings, request.mode)
        _guard_online(resolved)
        client = (
            llm_client
            if llm_client is not None and not resolved.is_online
            else LLMClient(resolved)
        )
        cache = ResponseCache(settings.db_path)
        try:
            source = _source_for(request.requirements_text, request.filename)
            if not source.packages:
                raise HTTPException(
                    status_code=400,
                    detail=(
                        "no dependencies found in the request; paste at least one pinned "
                        "dependency or choose a dependency file"
                    ),
                )
            result = scan_packages(
                source.packages,
                store,
                client=client,
                cache=cache,
                compression_level=(
                    request.compression_level
                    if request.compression_level is not None
                    else resolved.compression_level
                ),
                explain=request.explain,
                explain_limit=MAX_EXPLANATIONS,
            )
        except (RequirementParseError, SourceError) as exc:
            raise HTTPException(status_code=400, detail=_client_error(exc)) from exc
        finally:
            if client is not llm_client:
                client.close()
        explanations = result.explanations
        gate = None
        if request.fail_on:
            failures = gate_failures(result.findings, request.fail_on)
            gate = {
                "level": request.fail_on,
                "failed": bool(failures) or bool(result.not_checked),
                "count": len(failures),
                "unknown": sum(
                    1 for finding in failures if finding.advisory.severity == "unknown"
                ),
                "not_checked": len(result.not_checked),
            }
        return {
            "mode": resolved.mode,
            "notice": _online_notice(resolved) if resolved.is_online else LOCAL_NOTICE,
            "limits_notice": LIMITS_NOTICE,
            "source_kind": source.kind,
            "not_checked": list(source.skipped) + list(result.not_checked),
            "gate": gate,
            "packages": [
                {
                    "name": p.name,
                    "version": p.version,
                    "ecosystem": p.ecosystem,
                    "resolved_from": p.resolved_from,
                }
                for p in result.packages
            ],
            "no_match": result.no_match,
            "findings": [
                finding_dict(finding, explanations[index] if index < len(explanations) else None)
                for index, finding in enumerate(result.findings)
            ],
            "explanations": [explanation_dict(item) for item in explanations],
            "explanations_truncated": len(explanations) < len(result.findings),
        }

    @app.post("/ask")
    def ask(request: AskRequest) -> dict:
        resolved = _request_settings(settings, request.mode)
        _guard_online(resolved)
        client = (
            llm_client
            if llm_client is not None and not resolved.is_online
            else LLMClient(resolved)
        )
        try:
            source = _source_for(request.requirements_text, request.filename)
            answer = ask_packages(
                request.question,
                source.packages,
                store,
                client,
                cache=ResponseCache(settings.db_path),
            )
        except (RequirementParseError, SourceError) as exc:
            raise HTTPException(status_code=400, detail=_client_error(exc)) from exc
        finally:
            if client is not llm_client:
                client.close()
        return {
            "question": answer.question,
            "answer": answer.answer,
            "citations": list(answer.citations),
            "matched_finding_ids": list(answer.matched_finding_ids),
            "refused": answer.refused,
            "cached": answer.cached,
            "mode": resolved.mode,
        }

    @app.post("/sbom")
    def sbom(request: SbomRequest):
        try:
            source = _source_for(request.requirements_text, request.filename)
        except (RequirementParseError, SourceError) as exc:
            raise HTTPException(status_code=400, detail=_client_error(exc)) from exc
        result = ScanResult(source.packages, match_packages(source.packages, store), [], [])
        if request.format == "cyclonedx":
            return JSONResponse(cyclonedx_json(result, __version__))
        return PlainTextResponse(
            spdx_text(result, __version__), media_type="text/plain; charset=utf-8"
        )

    return app

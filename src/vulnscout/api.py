"""FastAPI surface: scan, ask, health and the single-file dashboard."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from vulnscout.cache import ResponseCache
from vulnscout.config import Settings, load_settings
from vulnscout.llm.client import LLMClient
from vulnscout.osv_store import OSVStore
from vulnscout.parsing import RequirementParseError
from vulnscout.pipeline import (
    LIMITS_NOTICE,
    ask_text,
    explanation_dict,
    finding_dict,
    scan_text,
)

DASHBOARD = Path(__file__).parent / "dashboard" / "static" / "index.html"

ONLINE_NOTICE = (
    "Online mode: the question and the matched advisories are sent to the DeepSeek API "
    "(https://api.deepseek.com). Your full dependency list is never sent."
)
LOCAL_NOTICE = (
    "Local mode: matching, ranking and explanations run on this machine through Ollama. "
    "Nothing leaves it."
)


class ScanRequest(BaseModel):
    requirements_text: str
    mode: Literal["local", "online"] | None = None
    online_opt_in: bool = False
    compression_level: Literal[0, 1, 2] | None = None


class AskRequest(BaseModel):
    question: str
    requirements_text: str
    mode: Literal["local", "online"] | None = None
    online_opt_in: bool = False


def _request_settings(base: Settings, mode: str | None, opt_in: bool) -> Settings:
    resolved_mode = mode or base.mode
    return replace(base, mode=resolved_mode, online_opt_in=bool(opt_in or base.online_opt_in))


def _guard_online(settings: Settings) -> None:
    if not settings.is_online:
        return
    if not settings.online_opt_in:
        raise HTTPException(
            status_code=400,
            detail=(
                "Online mode sends the question and the matched advisories to the DeepSeek API. "
                "Tick the DeepSeek opt-in (or run 'vulnscout mode online --opt-in-deepseek') "
                "before using it."
            ),
        )
    if not settings.deepseek_api_key:
        raise HTTPException(
            status_code=400,
            detail=(
                "Online mode needs DEEPSEEK_API_KEY in .env. DeepSeek receives the question and "
                "the matched advisories only."
            ),
        )


def create_app(
    settings: Settings | None = None,
    store: OSVStore | None = None,
    llm_client: LLMClient | None = None,
) -> FastAPI:
    settings = settings or load_settings()
    store = store or OSVStore(settings.db_path)
    store.init_db()
    app = FastAPI(title="VulnScout", version="0.1.0")
    app.state.settings = settings
    app.state.store = store
    app.state.llm_client = llm_client
    app.state.cache = ResponseCache(settings.db_path)

    @app.get("/health")
    def health() -> dict:
        return {
            "status": "ok",
            "mode": settings.mode,
            "online_opt_in": settings.online_opt_in,
        }

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> HTMLResponse:
        return HTMLResponse(DASHBOARD.read_text(encoding="utf-8"))

    @app.post("/scan")
    def scan(request: ScanRequest) -> dict:
        resolved = _request_settings(settings, request.mode, request.online_opt_in)
        _guard_online(resolved)
        client = (
            llm_client
            if llm_client is not None and not resolved.is_online
            else LLMClient(resolved)
        )
        cache = ResponseCache(settings.db_path)
        try:
            result = scan_text(
                request.requirements_text,
                store,
                client=client,
                cache=cache,
                compression_level=(
                    request.compression_level
                    if request.compression_level is not None
                    else resolved.compression_level
                ),
                allow_includes=False,
            )
        except RequirementParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        explanations = result.explanations
        return {
            "mode": resolved.mode,
            "notice": ONLINE_NOTICE if resolved.is_online else LOCAL_NOTICE,
            "limits_notice": LIMITS_NOTICE,
            "packages": [{"name": p.name, "version": p.version} for p in result.packages],
            "no_match": result.no_match,
            "findings": [
                finding_dict(finding, explanations[index] if index < len(explanations) else None)
                for index, finding in enumerate(result.findings)
            ],
            "explanations": [explanation_dict(item) for item in explanations],
        }

    @app.post("/ask")
    def ask(request: AskRequest) -> dict:
        resolved = _request_settings(settings, request.mode, request.online_opt_in)
        _guard_online(resolved)
        client = (
            llm_client
            if llm_client is not None and not resolved.is_online
            else LLMClient(resolved)
        )
        try:
            answer = ask_text(
                request.question,
                request.requirements_text,
                store,
                client,
                cache=ResponseCache(settings.db_path),
                allow_includes=False,
            )
        except RequirementParseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {
            "question": answer.question,
            "answer": answer.answer,
            "citations": list(answer.citations),
            "matched_finding_ids": list(answer.matched_finding_ids),
            "refused": answer.refused,
            "cached": answer.cached,
            "mode": resolved.mode,
        }

    return app

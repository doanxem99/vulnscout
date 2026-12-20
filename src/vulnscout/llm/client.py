"""One OpenAI-compatible client for both Ollama (local) and DeepSeek (online)."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass

import httpx

from vulnscout import __version__
from vulnscout.config import Settings, online_provider_label

# Vendor prices come from Settings so a different gateway reports its own cost.
# Defaults are DeepSeek list prices in USD per million tokens.


class OnlineOptInRequiredError(RuntimeError):
    pass


class LLMError(RuntimeError):
    pass


@dataclass(frozen=True)
class LLMResponse:
    content: str
    prompt_tokens: int
    completion_tokens: int
    elapsed_ms: float
    cost_usd: float


class LLMClient:
    _client: httpx.Client | None = None
    _owns_client = False

    def __init__(self, settings: Settings, http_client: httpx.Client | None = None):
        self.settings = settings
        self._client = http_client
        self._owns_client = False
        self._unreachable_error: str | None = None
        # Go routes and caches prompts per conversation; keep one id per client.
        self.session_id = uuid.uuid4().hex

    def _http_client(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(timeout=120)
            self._owns_client = True
        return self._client

    def close(self) -> None:
        """Close the connection pool this client created; clients passed in stay open."""
        if self._owns_client and self._client is not None:
            self._client.close()
        self._client = None
        self._owns_client = False
        self._unreachable_error = None

    @property
    def model(self) -> str:
        return self.settings.online_model if self.settings.is_online else self.settings.local_model

    @property
    def base_url(self) -> str:
        base = self.settings.online_base_url if self.settings.is_online else self.settings.local_base_url
        return base.rstrip("/")

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"VulnScout/{__version__} (Python dependency vulnerability assistant)",
            "x-opencode-session": self.session_id,
        }
        if self.settings.is_online:
            headers["Authorization"] = f"Bearer {self.settings.online_api_key or ''}"
        return headers

    def chat_json(self, system_prompt: str, user_prompt: str) -> LLMResponse:
        if self.settings.is_online:
            provider = online_provider_label(self.settings)
            if not self.settings.online_opt_in:
                raise OnlineOptInRequiredError(
                    f"Online mode sends the question and the matched advisories to the "
                    f"{provider}. It stays off until you opt in (VULNSCOUT_ONLINE_OPT_IN=1 or "
                    "'vulnscout mode online --opt-in-deepseek')."
                )
            if not self.settings.online_api_key:
                raise OnlineOptInRequiredError(
                    f"Online mode needs an API key for the {provider}: set "
                    "VULNSCOUT_ONLINE_API_KEY, OPENCODE_API_KEY or DEEPSEEK_API_KEY in .env."
                )
        if self._unreachable_error:
            raise LLMError(self._unreachable_error)

        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.0,
            "max_tokens": 700,
            "response_format": {"type": "json_object"},
        }
        started = time.perf_counter()
        try:
            response = self._http_client().post(
                f"{self.base_url}/chat/completions", json=body, headers=self._headers()
            )
        except httpx.HTTPError as exc:
            message = f"Cannot reach {self.base_url}: {exc}"
            self._unreachable_error = message
            raise LLMError(message) from exc
        elapsed_ms = (time.perf_counter() - started) * 1000
        if response.status_code != 200:
            raise LLMError(
                f"{self.base_url} returned HTTP {response.status_code}: {response.text[:300]}"
            )
        try:
            data = response.json() if response.content else {}
        except ValueError as exc:
            raise LLMError(f"{self.base_url} did not return JSON") from exc
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"Unexpected response shape from {self.base_url}") from exc
        usage = data.get("usage") or {}
        prompt_tokens = int(usage.get("prompt_tokens") or 0)
        completion_tokens = int(usage.get("completion_tokens") or 0)
        cost = 0.0
        if self.settings.is_online:
            cost = (
                prompt_tokens / 1_000_000 * self.settings.price_input_per_mtok
                + completion_tokens / 1_000_000 * self.settings.price_output_per_mtok
            )
        return LLMResponse(
            content=content,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            elapsed_ms=elapsed_ms,
            cost_usd=cost,
        )
